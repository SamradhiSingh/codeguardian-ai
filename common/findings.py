"""Finding helpers shared by agents: merging duplicates from different tools, masking secrets."""
from __future__ import annotations

import re

from .models import SEVERITY_ORDER, Finding, Severity

# CWEs that describe the same underlying problem (different tools label them differently)
FAMILIES = [
    {"CWE-78", "CWE-94", "CWE-95", "CWE-77"},            # command / code injection
    {"CWE-798", "CWE-259", "CWE-321", "CWE-522"},        # hard-coded secrets
    {"CWE-327", "CWE-328", "CWE-916"},                   # weak crypto / password hashing
    {"CWE-330", "CWE-338"},                              # weak randomness
    {"CWE-489", "CWE-605", "CWE-215"},                   # debug mode / exposed bind
    {"CWE-502", "CWE-20"},                               # unsafe deserialisation / yaml
    {"CWE-396", "CWE-703", "CWE-390"},                   # exception handling
]
SOURCE_PRIORITY = {"semgrep": 0, "builtin": 1, "gitleaks": 2, "bandit": 3, "pip-audit": 4, "ruff": 5, "llm": 6}


def _family(cwe: str | None) -> str:
    if not cwe:
        return ""
    for fam in FAMILIES:
        if cwe in fam:
            return sorted(fam)[0]
    return cwe


def _overlap(a: dict, b: dict, slack: int = 1) -> bool:
    return a["file_path"] == b["file_path"] and a["start_line"] <= b["end_line"] + slack and b["start_line"] <= a["end_line"] + slack


def _same_issue(a: dict, b: dict) -> bool:
    if not _overlap(a, b):
        return False
    # one tool never reports the same issue twice: different rules from the same tool are different issues
    if a.get("source") == b.get("source") and a.get("rule_id") != b.get("rule_id") and b.get("source") != "llm":
        return False
    if (a.get("cwe") == "CWE-1395" or b.get("cwe") == "CWE-1395") and a["start_line"] != b["start_line"]:
        return False  # each dependency line is its own finding
    fa, fb = _family(a.get("cwe")), _family(b.get("cwe"))
    if fa and fb:
        return fa == fb
    # no CWE on one side (bugs / smells): same category and similar title words
    if a["category"] != b["category"]:
        return False
    wa = set(re.findall(r"[a-z]{4,}", a["title"].lower()))
    wb = set(re.findall(r"[a-z]{4,}", b["title"].lower()))
    return bool(wa & wb) or (fa == fb == "" and a["start_line"] == b["start_line"])


def merge_findings(findings: list[dict]) -> list[dict]:
    """Merge the same issue reported by several tools into one finding.
    Keeps the most specific source, the highest deterministic severity and records every tool that agreed."""
    ordered = sorted(findings, key=lambda f: (f["file_path"], f["start_line"], SOURCE_PRIORITY.get(f.get("source", ""), 9)))
    merged: list[dict] = []
    for f in ordered:
        f = dict(f)
        f.setdefault("sources", [f.get("source", "")])
        target = next((m for m in merged if _same_issue(m, f)), None)
        if not target:
            merged.append(f)
            continue
        if f.get("source") not in target["sources"]:
            target["sources"].append(f.get("source"))
        if f.get("source") != "llm" and SEVERITY_ORDER[Severity(f["severity"])] < SEVERITY_ORDER[Severity(target["severity"])]:
            target["severity"] = f["severity"]
        target["start_line"] = min(target["start_line"], f["start_line"])
        target["end_line"] = max(target["end_line"], f["end_line"])
        for key in ("cwe", "owasp", "explanation", "suggested_fix"):
            if not target.get(key) and f.get(key):
                target[key] = f[key]
        if f.get("source") == "llm" and f.get("explanation") and len(f["explanation"]) > len(target.get("llm_explanation", "")):
            target["llm_explanation"] = f["explanation"]
            if f.get("suggested_fix"):
                target["llm_fix"] = f["suggested_fix"]
        target["references"] = sorted(set(target.get("references", [])) | set(f.get("references", [])))
    return merged


SECRET_VALUE_RX = re.compile(r"""(["'])([^"'\s]{6,})\1""")


def mask_secret(text: str) -> str:
    """Show only the first 4 characters of quoted values - used for secrets in reports and logs."""
    return SECRET_VALUE_RX.sub(lambda m: f"{m.group(1)}{m.group(2)[:4]}{'*' * 8}{m.group(1)}", text)


def to_models(items: list[dict]) -> list[Finding]:
    out = []
    for d in items:
        try:
            out.append(Finding.model_validate(d))
        except Exception:
            continue
    return out
