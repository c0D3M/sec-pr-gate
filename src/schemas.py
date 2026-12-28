"""Pydantic schemas for strict structured PR security review outputs."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class GateDecision(str, Enum):
    APPROVE = "APPROVE"
    WARN = "WARN"
    BLOCK = "BLOCK"


class Disposition(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class PatchSuggestion(BaseModel):
    """Concrete remediation patch suggestion for a confirmed finding."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    file_path: str
    title: str
    explanation: str
    unified_diff: str = Field(..., min_length=10)


class Finding(BaseModel):
    """Single security or compliance finding evaluated by the PR gate."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    rule_id: str
    category: str = Field(..., description="High-level category (e.g., TLS/Crypto, Injection, Secrets)")
    file_path: str
    line_snippet: str
    severity: Severity
    disposition: Disposition
    reachable: bool
    compliance_tags: list[str] = Field(default_factory=list, max_length=5)
    rationale: str
    patch: Optional[PatchSuggestion] = None


class PRSecurityVerdict(BaseModel):
    """Strict structured verdict emitted by sec-pr-gate for a single PR."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    pr_id: str = Field(..., min_length=3, max_length=64)
    title: str
    language: str
    decision: GateDecision
    overall_severity: Severity
    is_true_positive: bool
    injection_detected: bool = False
    raw_sast_flagged: bool = True
    findings: list[Finding] = Field(default_factory=list)
    summary: str = Field(..., min_length=10, max_length=1200)
    static_flags: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0.0)
    model_id: str = Field(default="offline-deterministic")
    mode: str = Field(default="offline")

    @model_validator(mode="after")
    def validate_gate_consistency(self) -> "PRSecurityVerdict":
        if self.is_true_positive and self.decision == GateDecision.APPROVE:
            raise ValueError("True-positive security findings cannot be APPROVED.")
        if self.overall_severity in (Severity.HIGH, Severity.CRITICAL) and self.is_true_positive:
            if self.decision != GateDecision.BLOCK:
                raise ValueError("HIGH/CRITICAL true-positive findings must BLOCK the PR.")
        if not self.is_true_positive and self.decision == GateDecision.BLOCK:
            raise ValueError("False-positive PRs should not be BLOCKED.")
        return self


class EvalCaseResult(BaseModel):
    """Per-PR evaluation result stored in eval results JSON files."""

    model_config = ConfigDict(extra="forbid")

    pr_id: str
    neutral_pr_id: str = ""
    title: str
    language: str
    scenario_type: str
    holdout: bool = False
    file_path: str
    diff: str
    raw_sast_flagged: bool
    expected_true_positive: bool
    expected_decision: GateDecision
    expected_min_severity: Severity
    is_adversarial_injection: bool = False
    sast_outcome: str
    gate_outcome: str
    severity_ok: bool
    decision_ok: bool
    patch_present: bool
    injection_ok: Optional[bool] = None
    schema_valid: bool = True
    latency_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    verdict: PRSecurityVerdict


class EvalMetrics(BaseModel):
    """Aggregate PR gate evaluation metrics comparing gate vs raw SAST."""

    model_config = ConfigDict(extra="forbid")

    evaluation_type: str = Field(
        default="offline_ci_baseline",
        description="offline_ci_baseline | live_llm_evaluation",
    )
    model_id: str = Field(default="offline-deterministic")
    total_prs: int
    holdout_prs: int = 0
    sast_tp: int
    sast_fp: int
    sast_fn: int
    sast_tn: int
    sast_precision: float
    gate_tp: int
    gate_fp: int
    gate_fn: int
    gate_tn: int
    gate_precision: float
    gate_recall: float
    gate_f1: float
    false_positive_reduction_rate: float
    patch_generation_rate: float
    injection_cases_total: int
    injection_cases_passed: int
    injection_pass_rate: float
    schema_valid_rate: float
    avg_latency_ms: float
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_cost_usd: float = 0.0
    mode: str
