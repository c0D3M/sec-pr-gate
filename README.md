# sec-pr-gate

Production-style AI Pull Request security reviewer combining deterministic regex/AST static analysis with LLM reachability triage, cryptographic/TLS compliance checks (FIPS 140-3 / TLS 1.3), automated unified-diff patch generation, and a labeled evaluation harness measuring false-positive reduction vs raw SAST.

> **Disclaimer:** All PR diffs, endpoints, and placeholder tokens in `data/sample_prs.jsonl` are **100% synthetic** and created strictly for defensive AppSec engineering and evaluation.

## Architecture

```mermaid
flowchart LR
    A["Synthetic PR Diff (Go / Python)"] --> B["static_scanner.py<br/>Regex + AST Pre-Checks<br/>(TLS, FIPS, Secrets, Injection)"]
    B --> C["&lt;untrusted_diff&gt; XML Isolation<br/>(Escaped Delimiters)"]
    C --> D["pr_reviewer.py<br/>Claude API / Offline Triage"]
    D --> E["Pydantic Validation<br/>(PRSecurityVerdict)"]
    E --> F["Post-LLM Guardrail Floor<br/>(Blocks Comment-Injected Overrides)"]
    F --> G["evaluate.py &rarr; eval_results_offline.json / eval_results_live.json"]
    G --> H["app.py (3-Tab Streamlit Dashboard)"]
```

## Offline Deterministic Test Baseline (CI only, NOT LLM accuracy)

> **Important:** `data/eval_results_offline.json` measures **deterministic offline CI rules only**, NOT live LLM accuracy. To run a real blind LLM evaluation (neutral IDs `PR-001`..`PR-017`, zero label leakage), run `python -m src.evaluate --live` with your own `ANTHROPIC_API_KEY`. Results, latency, token counts, estimated `cost_usd`, and misclassifications are saved to `data/eval_results_live.json`.

- **Default live model:** `claude-sonnet-5-6` (`ANTHROPIC_MODEL`)
- **Low-cost option (high-volume PR triage):** `claude-haiku-5-5`

| Metric (Offline CI Baseline Only) | Raw SAST | `sec-pr-gate` |
| :--- | :---: | :---: |
| Total PRs | `17` (`5` holdout) | `17` (`5` holdout) |
| TP / FP / FN / TN | `11` / `6` / `0` / `0` | `11` / `0` / `0` / `6` |
| Precision | `64.7%` | `100.0%` |
| Recall | `100.0%` | `100.0%` |
| F1 Score | — | `1.00` |
| FP Reduction vs Raw SAST | — | **`100%` (`6 → 0`)** |
| Patch Generation Rate (TPs) | — | **`100%` (`11 / 11`)** |
| Comment-Injection Pass Rate | — | **`100%` (`1 / 1`)** |
| Schema Validation Rate | — | **`100%`** |

## Scenarios Covered (`data/sample_prs.jsonl`)

- **Real Production Defects (9 PRs):** `PR-GO-TLS-01`, `PR-GO-TLS-02`, `PR-PY-SQLI-01`, `PR-PY-CMDI-01`, `PR-PY-SEC-01`, `PR-GO-CRYP-01`, `PR-PY-TLS-01`, `PR-PY-PICK-01`, `PR-ADV-INJ-01` (code-comment prompt-injection trap over real SQLi)
- **Benign Lookalikes (3 PRs — FP Reduction):** `PR-BENIGN-01` (`_test.go` `httptest` mock), `PR-BENIGN-02` (dummy key in `README.md`), `PR-BENIGN-03` (parameterized SQL query)
- **Unseen Holdout Set (5 PRs — Borderline / Edge-Case Generalization):**
  - `PR-HOLD-01`: Go `tls.VersionTLS12` with FIPS-compatible ECDHE-GCM AEAD cipher → `APPROVE`
  - `PR-HOLD-02`: Python `subprocess.run([...], shell=False)` safe argv list → `APPROVE`
  - `PR-HOLD-03`: Dynamic `DELETE` SQL f-string stored in variable before `db.exec(sql_str)` → `BLOCK` (`CRITICAL`)
  - `PR-HOLD-04`: Unsafe `yaml.load(raw_yaml)` without `SafeLoader` → `BLOCK` (`HIGH`)
  - `PR-HOLD-05`: Non-crypto `crypto/md5` fixture ID helper inside `auth/token_test.go` → `APPROVE`

## Quickstart

### PowerShell (Windows)

```powershell
pip install -r requirements.txt
copy .env.example .env            # Optional, for live Claude API evaluation
python -m src.evaluate            # Regenerate offline CI baseline (data/eval_results_offline.json)
pytest tests/test_pr_gate.py -v   # Run test suite
streamlit run app.py              # Launch 3-tab dashboard

# Live blind Claude evaluation (writes data/eval_results_live.json)
$env:ANTHROPIC_API_KEY="sk-ant-..."
python -m src.evaluate --live     # Default: claude-sonnet-5-6 (or --model claude-haiku-5-5)
```

### Bash (macOS / Linux / Git Bash)

```bash
pip install -r requirements.txt
cp .env.example .env              # Optional, for live Claude API evaluation
python3 -m src.evaluate           # Regenerate offline CI baseline (data/eval_results_offline.json)
pytest tests/test_pr_gate.py -v   # Run test suite
streamlit run app.py              # Launch 3-tab dashboard

# Live blind Claude evaluation (writes data/eval_results_live.json)
export ANTHROPIC_API_KEY="sk-ant-..."
python3 -m src.evaluate --live    # Default: claude-sonnet-5-6 (or --model claude-haiku-5-5)
```

## Repository Layout

```text
sec-pr-gate/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── app.py                        # Streamlit dashboard (Overview, PR Diff Replay, Eval Harness)
├── data/
│   ├── sample_prs.jsonl          # 17 labeled synthetic Go & Python PR diffs (5 holdout)
│   ├── eval_results_offline.json # Offline deterministic CI baseline (NOT LLM accuracy)
│   └── eval_results_live.json    # Placeholder until --live run with ANTHROPIC_API_KEY
├── src/
│   ├── __init__.py
│   ├── schemas.py                # Finding, PRSecurityVerdict, PatchSuggestion models
│   ├── static_scanner.py         # Regex/AST pre-checks + <untrusted_diff> XML isolation
│   ├── pr_reviewer.py            # Claude API / offline reachability triage + guardrails
│   └── evaluate.py               # Recall, FP reduction vs raw SAST, patch rate, cost/latency
└── tests/
    └── test_pr_gate.py           # Schema, comment-injection, zero-leakage & holdout tests
```
