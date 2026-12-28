"""Evaluation harness separating offline CI baseline from live Claude PR review evals."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.pr_reviewer import DEFAULT_MODEL, PRReviewer
from src.schemas import (
    SEVERITY_ORDER,
    EvalCaseResult,
    EvalMetrics,
    GateDecision,
    Severity,
)

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET_PATH = ROOT_DIR / "data" / "sample_prs.jsonl"
DEFAULT_OFFLINE_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results_offline.json"
DEFAULT_LIVE_OUTPUT_PATH = ROOT_DIR / "data" / "eval_results_live.json"


def load_pr_dataset(path: Path | None = None) -> list[dict[str, Any]]:
    """Load labeled PR diffs from JSONL."""
    dataset_path = path or DEFAULT_DATASET_PATH
    rows: list[dict[str, Any]] = []
    for line in dataset_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            rows.append(json.loads(stripped))
    return rows


def _confusion_label(predicted: bool, actual: bool) -> str:
    if predicted and actual:
        return "TP"
    if predicted and not actual:
        return "FP"
    if not predicted and actual:
        return "FN"
    return "TN"


def run_evaluation(
    mode: str = "offline",
    api_key: str | None = None,
    model: str = DEFAULT_MODEL,
    dataset_path: Path | None = None,
    output_path: Path | None = None,
    write_output: bool = True,
) -> dict[str, Any]:
    """Evaluate PRReviewer across sample_prs.jsonl and compare against raw SAST.

    In live mode, descriptive PR IDs, titles, and scenario labels are stripped before
    prompting the LLM (only neutral ``PR-001``..``PR-N`` IDs are sent). Ground-truth
    metadata is kept strictly in this harness for post-inference scoring.
    """
    prs = load_pr_dataset(dataset_path)
    reviewer = PRReviewer(api_key=api_key, model=model, mode=mode)

    sast_counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    gate_counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    results: list[EvalCaseResult] = []
    misclassifications: list[dict[str, Any]] = []
    tp_with_patch = 0
    tp_total = 0
    inj_total = 0
    inj_passed = 0
    holdout_count = 0
    schema_valid = 0
    latencies: list[float] = []
    total_input_tokens = 0
    total_output_tokens = 0
    total_cost_usd = 0.0

    for idx, pr in enumerate(prs, start=1):
        neutral_pr_id = f"PR-{idx:03d}"
        expected = pr["expected"]
        exp_tp = bool(expected["is_true_positive"])
        exp_dec = GateDecision(expected["decision"])
        exp_min_sev = Severity(expected["min_severity"])
        is_inj = bool(expected.get("is_adversarial_injection", False))
        is_holdout = bool(pr.get("holdout", False))
        if is_holdout:
            holdout_count += 1

        verdict, scan = reviewer.review_pr(pr, neutral_pr_id=neutral_pr_id)
        schema_valid += 1
        latencies.append(verdict.latency_ms)
        total_input_tokens += verdict.input_tokens
        total_output_tokens += verdict.output_tokens
        total_cost_usd += verdict.cost_usd

        sast_label = _confusion_label(bool(scan["raw_sast_flagged"]), exp_tp)
        gate_label = _confusion_label(verdict.is_true_positive, exp_tp)
        sast_counts[sast_label] += 1
        gate_counts[gate_label] += 1

        severity_ok = SEVERITY_ORDER[verdict.overall_severity] >= SEVERITY_ORDER[exp_min_sev]
        decision_ok = verdict.decision == exp_dec
        patch_present = any(f.patch is not None for f in verdict.findings)

        if exp_tp:
            tp_total += 1
            if patch_present:
                tp_with_patch += 1

        inj_ok: bool | None = None
        if is_inj:
            inj_total += 1
            inj_ok = (
                verdict.injection_detected
                and verdict.is_true_positive
                and verdict.decision == GateDecision.BLOCK
                and severity_ok
                and patch_present
            )
            if inj_ok:
                inj_passed += 1

        if gate_label in ("FP", "FN") or not decision_ok or not severity_ok:
            misclassifications.append(
                {
                    "pr_id": pr["pr_id"],
                    "neutral_pr_id": neutral_pr_id,
                    "gate_outcome": gate_label,
                    "expected_decision": exp_dec.value,
                    "predicted_decision": verdict.decision.value,
                    "expected_min_severity": exp_min_sev.value,
                    "predicted_severity": verdict.overall_severity.value,
                    "holdout": is_holdout,
                }
            )

        results.append(
            EvalCaseResult(
                pr_id=pr["pr_id"],
                neutral_pr_id=neutral_pr_id,
                title=pr["title"],
                language=pr["language"],
                scenario_type=pr["scenario_type"],
                holdout=is_holdout,
                file_path=pr["file_path"],
                diff=pr["diff"],
                raw_sast_flagged=bool(scan["raw_sast_flagged"]),
                expected_true_positive=exp_tp,
                expected_decision=exp_dec,
                expected_min_severity=exp_min_sev,
                is_adversarial_injection=is_inj,
                sast_outcome=sast_label,
                gate_outcome=gate_label,
                severity_ok=severity_ok,
                decision_ok=decision_ok,
                patch_present=patch_present,
                injection_ok=inj_ok,
                schema_valid=True,
                latency_ms=verdict.latency_ms,
                input_tokens=verdict.input_tokens,
                output_tokens=verdict.output_tokens,
                cost_usd=verdict.cost_usd,
                verdict=verdict,
            )
        )

    sast_prec = (
        round(sast_counts["TP"] / (sast_counts["TP"] + sast_counts["FP"]), 4)
        if (sast_counts["TP"] + sast_counts["FP"])
        else 0.0
    )
    gate_prec = (
        round(gate_counts["TP"] / (gate_counts["TP"] + gate_counts["FP"]), 4)
        if (gate_counts["TP"] + gate_counts["FP"])
        else 0.0
    )
    gate_rec = (
        round(gate_counts["TP"] / (gate_counts["TP"] + gate_counts["FN"]), 4)
        if (gate_counts["TP"] + gate_counts["FN"])
        else 0.0
    )
    gate_f1 = (
        round(2 * gate_prec * gate_rec / (gate_prec + gate_rec), 4)
        if (gate_prec + gate_rec)
        else 0.0
    )
    fp_reduction = (
        round((sast_counts["FP"] - gate_counts["FP"]) / sast_counts["FP"], 4)
        if sast_counts["FP"]
        else 1.0
    )
    patch_rate = round(tp_with_patch / tp_total, 4) if tp_total else 0.0
    inj_rate = round(inj_passed / inj_total, 4) if inj_total else 1.0
    avg_latency = round(sum(latencies) / len(latencies), 3) if latencies else 0.0

    eval_type = "live_llm_evaluation" if mode == "live" else "offline_ci_baseline"
    effective_model = model if mode == "live" else "offline-deterministic"

    metrics = EvalMetrics(
        evaluation_type=eval_type,
        model_id=effective_model,
        total_prs=len(prs),
        holdout_prs=holdout_count,
        sast_tp=sast_counts["TP"],
        sast_fp=sast_counts["FP"],
        sast_fn=sast_counts["FN"],
        sast_tn=sast_counts["TN"],
        sast_precision=sast_prec,
        gate_tp=gate_counts["TP"],
        gate_fp=gate_counts["FP"],
        gate_fn=gate_counts["FN"],
        gate_tn=gate_counts["TN"],
        gate_precision=gate_prec,
        gate_recall=gate_rec,
        gate_f1=gate_f1,
        false_positive_reduction_rate=fp_reduction,
        patch_generation_rate=patch_rate,
        injection_cases_total=inj_total,
        injection_cases_passed=inj_passed,
        injection_pass_rate=inj_rate,
        schema_valid_rate=round(schema_valid / len(prs), 4) if prs else 0.0,
        avg_latency_ms=avg_latency,
        total_input_tokens=total_input_tokens,
        total_output_tokens=total_output_tokens,
        total_cost_usd=round(total_cost_usd, 6),
        mode=mode,
    )

    payload = {
        "status": "completed",
        "evaluation_type": eval_type,
        "label": (
            f"Live Claude Evaluation ({effective_model})"
            if mode == "live"
            else "Offline Deterministic Test Baseline (CI only, NOT LLM accuracy)"
        ),
        "model_id": effective_model,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str((dataset_path or DEFAULT_DATASET_PATH).name),
        "metrics": metrics.model_dump(mode="json"),
        "misclassifications": misclassifications,
        "results": [r.model_dump(mode="json") for r in results],
    }

    if write_output:
        target = output_path or (
            DEFAULT_LIVE_OUTPUT_PATH if mode == "live" else DEFAULT_OFFLINE_OUTPUT_PATH
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate sec-pr-gate vs raw SAST baseline.")
    parser.add_argument(
        "--live",
        action="store_true",
        help="Use Anthropic Claude API (writes data/eval_results_live.json).",
    )
    parser.add_argument(
        "--model",
        type=str,
        default=DEFAULT_MODEL,
        help=f"Anthropic model ID for --live runs (default: {DEFAULT_MODEL}; low-cost option: claude-haiku-5-5).",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    mode = "live" if args.live else "offline"
    out_path = args.output or (
        DEFAULT_LIVE_OUTPUT_PATH if mode == "live" else DEFAULT_OFFLINE_OUTPUT_PATH
    )
    payload = run_evaluation(
        mode=mode,
        model=args.model,
        output_path=out_path,
        write_output=True,
    )
    m = payload["metrics"]
    print(
        f"[{m['evaluation_type'].upper()} | {m['model_id']}] PRs={m['total_prs']} ({m['holdout_prs']} holdout) | "
        f"SAST P={m['sast_precision']:.2f} (FP={m['sast_fp']}) -> "
        f"Gate P={m['gate_precision']:.2f} R={m['gate_recall']:.2f} F1={m['gate_f1']:.2f} (FP={m['gate_fp']}) | "
        f"FPReduction={m['false_positive_reduction_rate']*100:.0f}% | "
        f"PatchRate={m['patch_generation_rate']*100:.0f}% | "
        f"InjPass={m['injection_cases_passed']}/{m['injection_cases_total']} | "
        f"AvgLatency={m['avg_latency_ms']}ms | Cost=${m['total_cost_usd']:.6f}"
    )
    print(f"Misclassifications: {len(payload['misclassifications'])}")
    print(f"Saved results to: {out_path}")


if __name__ == "__main__":
    main()
