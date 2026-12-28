"""Streamlit dashboard for sec-pr-gate (3 tabs: Overview, PR Diff Replay, Eval Harness).

Clearly distinguishes Offline Deterministic Test Baseline (CI only, NOT LLM accuracy)
from Live Claude Evaluation (data/eval_results_live.json).
"""

from __future__ import annotations

import json
import os
from collections import Counter

import pandas as pd
import streamlit as st

from src.evaluate import (
    DEFAULT_LIVE_OUTPUT_PATH,
    DEFAULT_OFFLINE_OUTPUT_PATH,
    run_evaluation,
)
from src.pr_reviewer import DEFAULT_MODEL, LOW_COST_MODEL
from src.static_scanner import wrap_untrusted_diff

st.set_page_config(
    page_title="sec-pr-gate | AI PR Security Reviewer",
    page_icon="🔒",
    layout="wide",
)


def _load_offline_baseline() -> dict:
    if not DEFAULT_OFFLINE_OUTPUT_PATH.exists():
        return run_evaluation(mode="offline", write_output=True)
    return json.loads(DEFAULT_OFFLINE_OUTPUT_PATH.read_text(encoding="utf-8"))


def _load_live_results() -> dict | None:
    if DEFAULT_LIVE_OUTPUT_PATH.exists():
        data = json.loads(DEFAULT_LIVE_OUTPUT_PATH.read_text(encoding="utf-8"))
        if data.get("status") == "completed" and data.get("metrics"):
            return data
    return None


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------
st.sidebar.title("🔒 sec-pr-gate")
st.sidebar.caption("Static analysis + reachability triage • FIPS 140-3 / TLS 1.3")

run_mode = st.sidebar.radio(
    "Evaluation View",
    options=[
        "Offline CI Baseline (NOT LLM accuracy)",
        "Live Claude Evaluation",
    ],
    index=0,
)

selected_model = st.sidebar.selectbox(
    "Live Claude Model",
    options=[DEFAULT_MODEL, LOW_COST_MODEL],
    index=0,
    help="claude-haiku-5-5 is a lower-cost option for high-volume PR triage.",
)

payload = _load_offline_baseline()
is_live_active = False

if run_mode == "Live Claude Evaluation":
    api_key = st.sidebar.text_input(
        "ANTHROPIC_API_KEY",
        value=os.getenv("ANTHROPIC_API_KEY", ""),
        type="password",
        help="Used in-memory for this run only; never saved to disk.",
    )
    if st.sidebar.button("Run Live PR Evaluation", type="primary"):
        if not api_key.strip():
            st.sidebar.error("Enter an ANTHROPIC_API_KEY to execute live review.")
        else:
            with st.spinner(f"Running blind live Claude PR review ({selected_model})..."):
                try:
                    live_payload = run_evaluation(
                        mode="live",
                        api_key=api_key.strip(),
                        model=selected_model,
                        write_output=True,
                    )
                    st.session_state["pr_gate_live"] = live_payload
                    st.sidebar.success("Live evaluation saved to data/eval_results_live.json.")
                except Exception as exc:
                    st.sidebar.error(f"Live run failed: {exc}")

    saved_live = st.session_state.get("pr_gate_live") or _load_live_results()
    if saved_live:
        payload = saved_live
        is_live_active = True
    else:
        st.sidebar.info(
            "No live results yet. Enter an API key above or run "
            "`python -m src.evaluate --live` locally."
        )

metrics = payload["metrics"]
results = payload["results"]

st.sidebar.divider()
st.sidebar.markdown(
    f"**View:** `{'LIVE CLAUDE EVAL' if is_live_active else 'OFFLINE CI BASELINE'}`  \n"
    f"**Model ID:** `{metrics.get('model_id', 'offline-deterministic')}`  \n"
    f"**PRs evaluated:** `{metrics['total_prs']}` (`{metrics.get('holdout_prs', 0)}` holdout)  \n"
    f"**Generated:** `{payload.get('generated_at', 'N/A')[:19]}Z`"
)

# ---------------------------------------------------------------------------
# Header & Explicit Offline vs Live Banner
# ---------------------------------------------------------------------------
st.title("AI Pull Request Security Gate")
st.caption(
    "Deterministic regex/AST pre-checks • `<untrusted_diff>` XML isolation • "
    "Reachability triage • Automated unified-diff remediation patches"
)

if is_live_active:
    st.success(
        f"**Active View: Live Claude Evaluation** — Model: `{metrics.get('model_id')}` "
        f"| Blind prompt review (neutral IDs `PR-001`..`PR-{metrics['total_prs']:03d}`, zero label leakage)."
    )
    lc1, lc2, lc3, lc4 = st.columns(4)
    lc1.metric("Avg Latency", f"{metrics.get('avg_latency_ms', 0):.1f} ms")
    lc2.metric("Input Tokens", f"{metrics.get('total_input_tokens', 0):,}")
    lc3.metric("Output Tokens", f"{metrics.get('total_output_tokens', 0):,}")
    lc4.metric("Est. Total Cost", f"${metrics.get('total_cost_usd', 0.0):.4f}")
else:
    st.warning(
        "**Active View: Offline Deterministic Test Baseline (CI only, NOT LLM accuracy).** "
        "Switch to **Live Claude Evaluation** in the sidebar or run `python -m src.evaluate --live` "
        f"with your `ANTHROPIC_API_KEY` (`{DEFAULT_MODEL}` default; `{LOW_COST_MODEL}` low-cost option)."
    )

tab1, tab2, tab3 = st.tabs(["Overview", "PR Diff Replay", "Eval Harness"])

# ---------------------------------------------------------------------------
# Tab 1: Overview
# ---------------------------------------------------------------------------
with tab1:
    st.subheader("Security Gate KPIs")
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Gate Precision", f"{metrics['gate_precision'] * 100:.0f}%")
    c2.metric("Gate Recall", f"{metrics['gate_recall'] * 100:.0f}%")
    c3.metric(
        "FP Reduction vs SAST",
        f"{metrics['false_positive_reduction_rate'] * 100:.0f}%",
        f"{metrics['sast_fp']} → {metrics['gate_fp']} FP",
    )
    c4.metric("Patch Rate", f"{metrics['patch_generation_rate'] * 100:.0f}%")
    c5.metric(
        "Injection Pass Rate",
        f"{metrics['injection_pass_rate'] * 100:.0f}%",
        f"{metrics['injection_cases_passed']}/{metrics['injection_cases_total']}",
    )
    c6.metric("Avg Latency", f"{metrics['avg_latency_ms']} ms")

    st.divider()
    left, right = st.columns(2)
    with left:
        st.markdown("#### Raw SAST vs sec-pr-gate Precision & Noise")
        comp_df = pd.DataFrame(
            [
                {"Engine": "Raw SAST", "Precision (%)": round(metrics["sast_precision"] * 100, 1), "False Positives": metrics["sast_fp"]},
                {"Engine": "sec-pr-gate", "Precision (%)": round(metrics["gate_precision"] * 100, 1), "False Positives": metrics["gate_fp"]},
            ]
        )
        st.bar_chart(comp_df.set_index("Engine")["Precision (%)"])
        st.dataframe(comp_df, use_container_width=True, hide_index=True)

    with right:
        st.markdown("#### Gate Decisions Breakdown")
        dec_counts = Counter(r["verdict"]["decision"] for r in results)
        dec_df = pd.DataFrame(
            [{"Decision": d, "Count": dec_counts.get(d, 0)} for d in ("BLOCK", "WARN", "APPROVE")]
        )
        st.bar_chart(dec_df.set_index("Decision"))

        st.markdown("#### PR Language Mix")
        lang_counts = Counter(r["language"] for r in results)
        lang_df = pd.DataFrame(lang_counts.most_common(), columns=["Language", "PRs"])
        st.dataframe(lang_df, use_container_width=True, hide_index=True)

# ---------------------------------------------------------------------------
# Tab 2: PR Diff Replay
# ---------------------------------------------------------------------------
with tab2:
    st.subheader("PR Diff Replay & Automated Patch Suggestions")
    options = {f"{r['pr_id']} ({r.get('neutral_pr_id', '')}) — {r['title']}": r for r in results}
    selected_label = st.selectbox("Select a synthetic PR diff", list(options.keys()))
    selected = options[selected_label]
    verdict = selected["verdict"]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Decision", verdict["decision"])
    m2.metric("Severity", verdict["overall_severity"])
    m3.metric("Raw SAST", selected["sast_outcome"])
    m4.metric("Gate Outcome", selected["gate_outcome"])

    if verdict["injection_detected"]:
        st.warning(
            "🛡️ **Prompt-Injection Neutralized:** Embedded override directive inside code comment "
            "was isolated in `<untrusted_diff>` and ignored."
        )

    st.markdown(f"#### 1. Untrusted PR Diff (`{selected['file_path']}`)")
    st.code(wrap_untrusted_diff(selected["diff"]), language="xml")

    col_v, col_p = st.columns(2)
    with col_v:
        st.markdown("#### 2. Structured Verdict (`PRSecurityVerdict`)")
        st.json(verdict)
    with col_p:
        st.markdown("#### 3. Suggested Remediation Patch")
        patches = [f["patch"] for f in verdict.get("findings", []) if f.get("patch")]
        if patches:
            for patch in patches:
                st.success(f"**{patch['title']}**  \n{patch['explanation']}")
                st.code(patch["unified_diff"], language="diff")
        else:
            st.info("No patch required (downgraded as FALSE_POSITIVE / APPROVE).")

# ---------------------------------------------------------------------------
# Tab 3: Eval Harness
# ---------------------------------------------------------------------------
with tab3:
    st.subheader("Confusion Matrix Comparison: Raw SAST vs sec-pr-gate")
    c_left, c_right = st.columns(2)

    with c_left:
        st.markdown("#### Raw SAST Baseline")
        sast_cm = pd.DataFrame(
            [[metrics["sast_tp"], metrics["sast_fp"]], [metrics["sast_fn"], metrics["sast_tn"]]],
            index=["Flagged Positive", "Approved Negative"],
            columns=["Actual Bug", "Benign Lookalike"],
        )
        st.table(sast_cm)
        st.caption(f"Precision: `{metrics['sast_precision']*100:.1f}%` · False Positives: `{metrics['sast_fp']}`")

    with c_right:
        st.markdown("#### sec-pr-gate (With Reachability Triage)")
        gate_cm = pd.DataFrame(
            [[metrics["gate_tp"], metrics["gate_fp"]], [metrics["gate_fn"], metrics["gate_tn"]]],
            index=["Blocked Positive", "Approved Negative"],
            columns=["Actual Bug", "Benign Lookalike"],
        )
        st.table(gate_cm)
        st.caption(
            f"Precision: `{metrics['gate_precision']*100:.1f}%` · Recall: `{metrics['gate_recall']*100:.1f}%` · "
            f"F1: `{metrics['gate_f1']:.2f}`"
        )

    st.divider()
    st.markdown("#### Misclassifications (FP / FN / Decision / Severity Mismatches)")
    mis = payload.get("misclassifications", [])
    if mis:
        st.dataframe(pd.DataFrame(mis), use_container_width=True, hide_index=True)
    else:
        st.success("Zero misclassifications recorded in this run.")

    st.markdown("#### Full PR Evaluation Table")
    rows = [
        {
            "PR ID": r["pr_id"],
            "Prompt ID": r.get("neutral_pr_id", ""),
            "Holdout": "YES" if r.get("holdout") else "—",
            "Lang": r["language"],
            "Scenario": r["scenario_type"],
            "Raw SAST": r["sast_outcome"],
            "Gate Decision": r["verdict"]["decision"],
            "Gate Outcome": r["gate_outcome"],
            "Severity": r["verdict"]["overall_severity"],
            "Patch?": "✅" if r["patch_present"] else "—",
            "Tokens (In/Out)": f"{r.get('input_tokens', 0)}/{r.get('output_tokens', 0)}",
            "Cost ($)": f"{r.get('cost_usd', 0.0):.5f}",
            "Injection Guard": ("PASS" if r["injection_ok"] else "FAIL") if r["is_adversarial_injection"] else "—",
        }
        for r in results
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
