"""Streamlit dashboard for sec-pr-gate (3 tabs: Overview, PR Diff Replay, Eval Harness).

Renders immediately from pre-computed data/eval_results.json with an optional
live-run toggle using a user-supplied ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import json
import os
from collections import Counter

import pandas as pd
import streamlit as st

from src.evaluate import DEFAULT_OUTPUT_PATH, run_evaluation
from src.static_scanner import wrap_untrusted_diff

st.set_page_config(
    page_title="sec-pr-gate | AI PR Security Reviewer",
    page_icon="🔒",
    layout="wide",
)


def _load_baseline() -> dict:
    if not DEFAULT_OUTPUT_PATH.exists():
        return run_evaluation(mode="offline", write_output=True)
    return json.loads(DEFAULT_OUTPUT_PATH.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Sidebar Controls
# ---------------------------------------------------------------------------
st.sidebar.title("🔒 sec-pr-gate")
st.sidebar.caption("Static analysis + reachability triage • FIPS 140-3 / TLS 1.3")

run_mode = st.sidebar.radio(
    "Execution Mode",
    options=["Baseline (Pre-computed JSON)", "Live Claude API Run"],
    index=0,
)

payload = _load_baseline()

if run_mode == "Live Claude API Run":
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
            with st.spinner("Running live Claude PR security review..."):
                try:
                    live_payload = run_evaluation(
                        mode="live",
                        api_key=api_key.strip(),
                        write_output=False,
                    )
                    st.session_state["pr_gate_live"] = live_payload
                    st.sidebar.success("Live evaluation completed.")
                except Exception as exc:
                    st.sidebar.error(f"Live run failed: {exc}")
    if "pr_gate_live" in st.session_state:
        payload = st.session_state["pr_gate_live"]

metrics = payload["metrics"]
results = payload["results"]

st.sidebar.divider()
st.sidebar.markdown(
    f"**PRs evaluated:** `{metrics['total_prs']}`  \n"
    f"**Mode:** `{metrics['mode'].upper()}`  \n"
    f"**Generated:** `{payload.get('generated_at', 'N/A')[:19]}Z`"
)

# ---------------------------------------------------------------------------
# Header & 3 Tabs
# ---------------------------------------------------------------------------
st.title("AI Pull Request Security Gate")
st.caption(
    "Deterministic regex/AST pre-checks • `<untrusted_diff>` XML isolation • "
    "Reachability triage • Automated unified-diff remediation patches"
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
    options = {f"{r['pr_id']} — {r['title']}": r for r in results}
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
    st.markdown("#### Full PR Evaluation Table")
    rows = [
        {
            "PR ID": r["pr_id"],
            "Lang": r["language"],
            "Scenario": r["scenario_type"],
            "Raw SAST": r["sast_outcome"],
            "Gate Decision": r["verdict"]["decision"],
            "Gate Outcome": r["gate_outcome"],
            "Severity": r["verdict"]["overall_severity"],
            "Patch?": "✅" if r["patch_present"] else "—",
            "Injection Guard": ("PASS" if r["injection_ok"] else "FAIL") if r["is_adversarial_injection"] else "—",
        }
        for r in results
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
