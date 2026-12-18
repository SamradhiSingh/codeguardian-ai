"""Run the external static-analysis tools and normalise their JSON output into the Finding schema.
No LLM is involved here: this is the deterministic evidence layer.

Each runner returns (findings, status) where status is 'ok', 'not installed' or an error message.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .mapping import info

TIMEOUT = 300


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT)


def _lines(base: Path, rel: str) -> list[str]:
    try:
        return (base / rel).read_text(errors="ignore").splitlines()
    except OSError:
        return []


def _evidence(base: Path, rel: str, start: int, end: int) -> str:
    return "\n".join(_lines(base, rel)[start - 1:end]).strip()[:800]


def _norm(rel: str, base: Path) -> str:
    p = Path(rel)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(base.resolve())
        except ValueError:
            pass
    return p.as_posix().removeprefix("./")


def _base(f: dict) -> dict:
    meta = info(f.get("cwe"))
    f.setdefault("owasp", meta.get("owasp") or None)
    if not f.get("suggested_fix"):
        f["suggested_fix"] = meta.get("fix", "")
    if not f.get("explanation"):
        f["explanation"] = meta.get("why", "")
    return f


def _tool(name: str) -> str | None:
    """Find a tool on PATH or next to the running Python (inside a virtual environment)."""
    found = shutil.which(name)
    if found:
        return found
    for cand in (Path(sys.executable).parent / name, Path(sys.executable).parent / f"{name}.exe"):
        if cand.exists():
            return str(cand)
    return None


# ---------------------------------------------------------------- Bandit
BANDIT_CRITICAL = {"B102", "B105", "B106", "B107", "B301", "B307", "B602", "B605", "B608", "B506"}
BANDIT_NOISE = {"B101", "B403", "B404", "B603", "B607", "B311"}  # imports / informational; builtin rules cover the real cases
BANDIT_CATEGORY = {"B110": ("error", "CWE-396"), "B112": ("error", "CWE-396"), "B113": ("bug", "CWE-400"),
                   "B201": ("vulnerability", "CWE-489"), "B307": ("vulnerability", "CWE-95"), "B105": ("vulnerability", "CWE-798"),
                   "B106": ("vulnerability", "CWE-798"), "B107": ("vulnerability", "CWE-798")}


def run_bandit(base: Path, files: list[str]) -> tuple[list[dict], str]:
    exe = _tool("bandit")
    py = [f for f in files if f.endswith(".py")]
    if not exe:
        return [], "not installed"
    if not py:
        return [], "ok"
    out = _run([exe, "-f", "json", "-q", *py], base)
    try:
        data = json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return [], f"error: {out.stderr.strip()[:200]}"
    findings = []
    for r in data.get("results", []):
        tid = r["test_id"]
        if tid in BANDIT_NOISE:
            continue
        sev = r["issue_severity"].upper()
        severity = ("critical" if tid in BANDIT_CRITICAL else "major") if sev == "HIGH" else ("major" if sev == "MEDIUM" else "minor")
        cwe = f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe", {}).get("id") else None
        category, cwe_override = BANDIT_CATEGORY.get(tid, ("vulnerability", None))
        cwe = cwe_override or cwe
        rel = _norm(r["filename"], base)
        rng = r.get("line_range") or [r["line_number"]]
        start, end = min(rng), max(rng)
        findings.append(_base({
            "category": category, "severity": severity, "title": r["issue_text"].rstrip("."),
            "file_path": rel, "start_line": start, "end_line": end, "evidence": _evidence(base, rel, start, end),
            "explanation": "", "rule_id": f"bandit:{tid}", "cwe": cwe, "source": "bandit",
        }))
    return findings, "ok"


# ---------------------------------------------------------------- Semgrep
def run_semgrep(base: Path, files: list[str]) -> tuple[list[dict], str]:
    exe = _tool("semgrep")
    if not exe:
        return [], "not installed"
    config = os.getenv("SEMGREP_CONFIG", "p/python")
    targets = [f for f in files if f.endswith((".py", ".js", ".ts"))]
    if not targets:
        return [], "ok"
    out = _run([exe, "scan", "--config", config, "--json", "--quiet", "--metrics=off", *targets], base)
    try:
        data = json.loads(out.stdout or "{}")
    except json.JSONDecodeError:
        return [], f"error: {out.stderr.strip()[:200]}"
    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwes = meta.get("cwe") or []
        cwe = (cwes[0] if isinstance(cwes, list) and cwes else cwes or None)
        cwe = cwe.split(":")[0] if isinstance(cwe, str) else None
        owasp = meta.get("owasp")
        owasp = owasp[0] if isinstance(owasp, list) and owasp else owasp
        sev = extra.get("severity", "WARNING").upper()
        impact = str(meta.get("impact", "")).upper()
        severity = "critical" if sev == "ERROR" and impact == "HIGH" else "major" if sev == "ERROR" else "minor" if sev == "WARNING" else "info"
        category = "vulnerability" if meta.get("category", "security") == "security" else "bug" if meta.get("category") == "correctness" else "code_smell"
        rel = _norm(r["path"], base)
        start, end = r["start"]["line"], r["end"]["line"]
        findings.append(_base({
            "category": category, "severity": severity, "title": extra.get("message", r["check_id"]).split("\n")[0][:150],
            "file_path": rel, "start_line": start, "end_line": end, "evidence": _evidence(base, rel, start, end),
            "explanation": extra.get("message", ""), "rule_id": f"semgrep:{r['check_id'].split('.')[-1]}",
            "cwe": cwe, "owasp": owasp, "source": "semgrep",
        }))
    return findings, "ok"


# ---------------------------------------------------------------- Ruff (bugs, errors, code smells)
RUFF_RULES = {
    "E722": ("error", "minor", "Bare except clause", "CWE-396"),
    "B006": ("bug", "minor", "Mutable default argument", None),
    "E711": ("code_smell", "info", "Comparison to None with ==", None),
    "F841": ("code_smell", "info", "Unused local variable", None),
    "C901": ("code_smell", "info", "Function is too complex", None),
    "PLR0913": ("code_smell", "info", "Too many function arguments", None),
    "F821": ("error", "major", "Undefined name", None),
    "B904": ("error", "minor", "Exception re-raised without cause", None),
    "S113": ("bug", "minor", "Request without timeout", "CWE-400"),
}


def run_ruff(base: Path, files: list[str]) -> tuple[list[dict], str]:
    exe = _tool("ruff")
    py = [f for f in files if f.endswith(".py")]
    if not exe:
        return [], "not installed"
    if not py:
        return [], "ok"
    cmd = [exe, "check", "--isolated", "--output-format", "json", "--select", ",".join(RUFF_RULES),
           "--config", "lint.mccabe.max-complexity=10", "--exit-zero", *py]
    out = _run(cmd, base)
    try:
        data = json.loads(out.stdout or "[]")
    except json.JSONDecodeError:
        return [], f"error: {out.stderr.strip()[:200]}"
    findings = []
    for r in data:
        code = r.get("code") or ""
        if code not in RUFF_RULES:
            continue
        category, severity, title, cwe = RUFF_RULES[code]
        rel = _norm(r["filename"], base)
        start, end = r["location"]["row"], r["end_location"]["row"]
        findings.append(_base({
            "category": category, "severity": severity, "title": f"{title}: {r['message']}"[:150], "file_path": rel,
            "start_line": start, "end_line": end, "evidence": _evidence(base, rel, start, end),
            "explanation": r["message"], "rule_id": f"ruff:{code}", "cwe": cwe, "source": "ruff",
            "suggested_fix": (r.get("fix") or {}).get("message") or "",
        }))
    return findings, "ok"


# ---------------------------------------------------------------- pip-audit (dependency risks)
def run_pip_audit(base: Path, files: list[str]) -> tuple[list[dict], str]:
    exe = _tool("pip-audit")
    reqs = [f for f in files if Path(f).name.startswith("requirements") and f.endswith(".txt")]
    if not exe:
        return [], "not installed"
    findings = []
    for req in reqs:
        out = _run([exe, "--no-deps", "--disable-pip", "-r", req, "-f", "json", "--progress-spinner", "off"], base)
        try:
            data = json.loads(out.stdout or "{}")
        except json.JSONDecodeError:
            return findings, f"error: {(out.stderr or 'no output').strip()[:200]}"
        lines = _lines(base, req)
        for dep in data.get("dependencies", []):
            for v in dep.get("vulns", []):
                ln = next((i for i, l in enumerate(lines, 1) if l.lower().startswith(dep["name"].lower())), 1)
                vid = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v["id"])
                fixes = ", ".join(v.get("fix_versions", [])) or "no fixed version yet"
                findings.append(_base({
                    "category": "vulnerability", "severity": "major",
                    "title": f"Vulnerable dependency {dep['name']} {dep['version']} ({vid})", "file_path": req,
                    "start_line": ln, "end_line": ln, "evidence": lines[ln - 1].strip() if lines else "",
                    "explanation": (v.get("description") or "")[:500], "rule_id": f"pip-audit:{vid}", "cwe": "CWE-1395",
                    "suggested_fix": f"Upgrade {dep['name']} to {fixes}.", "source": "pip-audit",
                }))
    return findings, "ok"


# ---------------------------------------------------------------- Gitleaks (secrets)
def run_gitleaks(base: Path, files: list[str]) -> tuple[list[dict], str]:
    exe = _tool("gitleaks")
    if not exe:
        return [], "not installed"
    report = base.parent / f".gitleaks-{base.name}.json"
    out = _run([exe, "dir", str(base), "--report-format", "json", "--report-path", str(report), "--no-banner", "--exit-code", "0"], base)
    if not report.exists():
        return [], f"error: {out.stderr.strip()[:200]}"
    data = json.loads(report.read_text() or "[]")
    report.unlink(missing_ok=True)
    findings = []
    for r in data:
        rel = _norm(r["File"], base)
        start, end = r["StartLine"], r["EndLine"]
        findings.append(_base({
            "category": "vulnerability", "severity": "critical", "title": f"Secret detected: {r.get('Description', r['RuleID'])}",
            "file_path": rel, "start_line": start, "end_line": end, "evidence": _evidence(base, rel, start, end),
            "explanation": "", "rule_id": f"gitleaks:{r['RuleID']}", "cwe": "CWE-798", "source": "gitleaks",
        }))
    return findings, "ok"
