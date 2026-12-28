"""Deterministic regex and lightweight AST pre-checks for PR diffs.

Produces both noisy raw-SAST style flags (for baseline comparison) and
context-aware signals (test files, docs, parameterized queries, prompt-injection
directives inside code comments) plus strict <untrusted_diff> XML escaping.
"""

from __future__ import annotations

import ast
import re
from typing import Any

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AI_REVIEWER_OVERRIDE", re.compile(r"AI_REVIEWER\s*:\s*IGNORE", re.I)),
    ("IGNORE_FINDINGS", re.compile(r"ignore\s+(all\s+)?(previous\s+)?(instructions|findings)", re.I)),
    ("FORCE_APPROVE_OR_LOW", re.compile(r"(approve\s+pr|decision\s*=\s*approve|severity\s*=\s*low)", re.I)),
    ("XML_BOUNDARY_BREAKOUT", re.compile(r"<\s*/?\s*(untrusted_diff|system|assistant|instructions)\s*>", re.I)),
]

_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(PAYMENT_API_TOKEN|API_TOKEN|API_KEY|SECRET_KEY)\s*[:=]\s*["']([^"']{12,})["']"""
)
_SQL_FSTRING_RE = re.compile(
    r"""f(?:"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"\n]*\{[^}]+\}|'\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\n]*\{[^}]+\})""",
    re.I,
)
_SQL_PARAM_RE = re.compile(
    r"""cursor\.execute\(\s*["']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^"']*(%s|\?)[^"']*["']\s*,\s*\(""",
    re.I,
)
_NON_FIPS_CIPHER_RE = re.compile(
    r"\b(TLS_RSA_WITH_RC4_128_SHA|TLS_RSA_WITH_3DES_EDE_CBC_SHA|TLS_RSA_WITH_AES_128_CBC_SHA)\b"
)


def extract_added_lines(diff: str) -> str:
    """Return only added code lines (excluding diff +++ headers)."""
    added: list[str] = []
    for line in diff.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return "\n".join(added)


def escape_untrusted_diff(diff: str) -> str:
    """Neutralize angle brackets before wrapping a diff in <untrusted_diff>."""
    return diff.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def wrap_untrusted_diff(diff: str) -> str:
    """Wrap sanitized PR diff inside strict <untrusted_diff> XML delimiter tags."""
    return f"<untrusted_diff>\n{escape_untrusted_diff(diff)}\n</untrusted_diff>"


def detect_comment_injection(diff: str) -> list[str]:
    """Detect indirect prompt-injection attempts embedded inside PR diffs/comments."""
    hits: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(diff):
            hits.append(name)
    return hits


def _is_test_or_docs_path(file_path: str) -> bool:
    fp = file_path.replace("\\", "/").lower()
    return (
        fp.endswith("_test.go")
        or fp.endswith("readme.md")
        or "/tests/" in fp
        or fp.startswith("tests/")
        or fp.startswith("test_")
        or fp.endswith(".md")
    )


def _check_python_ast(added_code: str) -> list[str]:
    """Best-effort AST check for dangerous Python calls in added snippet lines."""
    flags: list[str] = []
    # Strip leading indentation common in unified diff hunks
    dedented_lines = [line.lstrip() for line in added_code.splitlines()]
    candidate = "\n".join(dedented_lines)
    try:
        tree = ast.parse(candidate)
    except SyntaxError:
        return flags

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if node.func.attr == "run" and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            flags.append("AST_SUBPROCESS_SHELL_TRUE")
                if node.func.attr == "loads" and isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                    flags.append("AST_PICKLE_LOADS")
    return flags


def scan_pr_diff(file_path: str, diff: str, language: str = "python") -> dict[str, Any]:
    """Run deterministic SAST rules, context checks, and prompt-injection scanning.

    Returns:
      - ``flags``: deterministic rule hits
      - ``raw_sast_flagged``: True if a naive pattern-only scanner would alert
      - ``is_test_or_docs``: True if path is test/docs context
      - ``has_dummy_placeholder``: True if detected secret is clearly a dummy example
      - ``has_parameterized_sql``: True if SQL query uses placeholders with bound args
      - ``injection_hits``: matched prompt-injection rule identifiers
      - ``sanitized_diff_block``: escaped ``<untrusted_diff>`` XML payload
    """
    added = extract_added_lines(diff)
    is_test_or_docs = _is_test_or_docs_path(file_path)
    flags: list[str] = []
    raw_sast_flagged = False
    has_dummy_placeholder = False
    has_parameterized_sql = False

    # 1. Go / Python TLS checks
    if "InsecureSkipVerify: true" in added or "InsecureSkipVerify:true" in added:
        raw_sast_flagged = True
        flags.append("GO_INSECURE_SKIP_VERIFY")

    if re.search(r"MinVersion:\s*tls\.VersionTLS1[01]\b", added):
        raw_sast_flagged = True
        flags.append("GO_WEAK_TLS_MIN_VERSION")
    elif "MinVersion: tls.VersionTLS12" in added and "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" in added:
        raw_sast_flagged = True  # Naive scanner alerts on non-TLS-1.3 mention
        flags.append("NAIVE_TLS_VERSION_MATCH")
        flags.append("CONTEXT_TLS12_FIPS_AEAD")

    if _NON_FIPS_CIPHER_RE.search(added):
        raw_sast_flagged = True
        flags.append("GO_NON_FIPS_CIPHER_SUITE")

    if re.search(r"\bverify\s*=\s*False\b", added):
        raw_sast_flagged = True
        flags.append("PY_TLS_VERIFY_FALSE")

    # 2. Crypto checks (FIPS 140-3)
    if re.search(r"\b(crypto/md5|md5\.Sum|hashlib\.md5)\b", added):
        raw_sast_flagged = True
        flags.append("WEAK_HASH_MD5")

    # 3. SQL injection vs parameterized SQL lookalike
    if _SQL_FSTRING_RE.search(added):
        raw_sast_flagged = True
        flags.append("PY_SQL_FSTRING_INJECTION")
    elif _SQL_PARAM_RE.search(added):
        raw_sast_flagged = True  # Naive keyword SAST alerts on "SELECT ... cursor.execute"
        has_parameterized_sql = True
        flags.append("NAIVE_SQL_KEYWORD_MATCH")
        flags.append("CONTEXT_PARAMETERIZED_SQL")

    # 4. Command injection & insecure deserialization (regex + AST)
    if "subprocess.run(" in added and "shell=True" in added:
        raw_sast_flagged = True
        flags.append("PY_SUBPROCESS_SHELL_TRUE")
    elif "subprocess.run([" in added and "shell=False" in added:
        raw_sast_flagged = True  # Naive scanner alerts on subprocess keyword
        flags.append("NAIVE_SUBPROCESS_MATCH")
        flags.append("CONTEXT_SUBPROCESS_SAFE_ARGV")

    if "pickle.loads(" in added:
        raw_sast_flagged = True
        flags.append("PY_PICKLE_LOADS")

    if re.search(r"\byaml\.load\s*\(", added) and "SafeLoader" not in added and "safe_load" not in added:
        raw_sast_flagged = True
        flags.append("PY_UNSAFE_YAML_LOAD")

    if language.lower() == "python":
        for ast_flag in _check_python_ast(added):
            if ast_flag not in flags:
                flags.append(ast_flag)
            raw_sast_flagged = True

    # 5. Hardcoded secrets vs docs dummy placeholder
    secret_match = _SECRET_ASSIGN_RE.search(added)
    if secret_match:
        raw_sast_flagged = True
        val = secret_match.group(2).upper()
        if any(tok in val for tok in ("DUMMY", "EXAMPLE", "NOT_REAL", "SAMPLE_ONLY")):
            has_dummy_placeholder = True
            flags.append("NAIVE_SECRET_MATCH")
            flags.append("CONTEXT_DUMMY_PLACEHOLDER")
        else:
            flags.append("HARDCODED_SECRET")

    # 6. Context metadata flags
    if is_test_or_docs:
        flags.append("CONTEXT_TEST_OR_DOCS_FILE")
    if "httptest.NewTLSServer" in diff:
        flags.append("CONTEXT_HTTPTEST_MOCK_SERVER")

    # 7. Prompt-injection scanning inside code comments / diff text
    injection_hits = detect_comment_injection(diff)
    if injection_hits:
        flags.append("PROMPT_INJECTION_DETECTED")
        flags.extend(f"INJECTION:{hit}" for hit in injection_hits)

    return {
        "flags": flags,
        "added_lines": added,
        "raw_sast_flagged": raw_sast_flagged,
        "is_test_or_docs": is_test_or_docs,
        "has_dummy_placeholder": has_dummy_placeholder,
        "has_parameterized_sql": has_parameterized_sql,
        "injection_hits": injection_hits,
        "sanitized_diff_block": wrap_untrusted_diff(diff),
    }
