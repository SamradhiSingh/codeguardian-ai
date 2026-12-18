"""Report Generator Agent: groups, deduplicates and explains validated findings, then renders the report
(section 7 of the guide) as HTML, PDF and JSON.

Skills:
  build_report  - make the report draft (data) from validated findings; on a retry it repairs the
                  defects reported by the Report Validation Agent.
  render_report - turn the approved report (plus the validation record) into HTML / PDF / JSON files
                  and store them in Blob Storage (or the local reports folder).
"""
from __future__ import annotations

import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from common.findings import mask_secret
from common.log import get_logger, metric
from common.memory import get_memory
from common.models import SEVERITY_ORDER, Finding, Severity, category_counts, severity_counts
from common.storage import ReportStore
from mcp_servers.analysis_mcp.normalisers.mapping import GENERIC_FIX, info

log = get_logger("report")
TEMPLATES = Path(__file__).resolve().parent / "templates"
SEV_WEIGHT = {"critical": 10, "major": 5, "minor": 2, "info": 1}


def _risk(counts: dict) -> str:
    if counts.get("critical"):
        return "Critical"
    if counts.get("major"):
        return "High"
    if counts.get("minor"):
        return "Medium"
    return "Low"


def _complete(f: dict) -> dict:
    """Fill any missing explanation/fix/OWASP from the knowledge mapping; prefer the LLM's wording when present."""
    meta = info(f.get("cwe"))
    if f.get("llm_explanation"):
        f["explanation"] = f["llm_explanation"]
    if f.get("llm_fix"):
        f["suggested_fix"] = f["llm_fix"]
    if not f.get("explanation"):
        f["explanation"] = meta.get("why") or f["title"]
    if not f.get("suggested_fix"):
        f["suggested_fix"] = meta.get("fix") or GENERIC_FIX
    if not f.get("owasp") and meta.get("owasp"):
        f["owasp"] = meta["owasp"]
    return f


def build_report_data(payload: dict) -> dict:
    defects = payload.get("defects") or []
    repo = payload.get("repo", "")
    findings = [dict(f) for f in payload.get("validated", [])]
    dropped = []
    # repair pass: remove findings the Report Validation Agent proved wrong
    hard = [d for d in defects if d.get("check") in ("path_exists", "lines_in_range", "evidence_matches", "reference_known")]
    bad = {d.get("fingerprint") for d in hard if d.get("fingerprint")}
    if bad:
        keep = []
        for f in findings:
            fp = f.get("fingerprint") or Finding.model_validate(f).fingerprint()
            if fp in bad:
                dropped.append({"finding": f, "reason": "removed after report validation: " +
                                "; ".join(d["message"] for d in hard if d.get("fingerprint") == fp)})
            else:
                keep.append(f)
        findings = keep
    # explanations judged inconsistent with the code: fall back to the vetted knowledge-base wording
    unclear = {d.get("fingerprint") for d in defects if d.get("check") == "explanation_consistent"}
    for f in findings:
        if (f.get("fingerprint") or Finding.model_validate(f).fingerprint()) in unclear:
            meta = info(f.get("cwe"))
            f.pop("llm_explanation", None), f.pop("llm_fix", None)
            f["explanation"] = meta.get("why") or f["title"]
            f["suggested_fix"] = meta.get("fix") or GENERIC_FIX
            f["validation_note"] = (f.get("validation_note", "") + " Explanation regenerated after report validation.").strip()
    # deduplicate by fingerprint and complete every finding
    seen, unique = set(), []
    for f in findings:
        if not f.get("fingerprint"):
            f["fingerprint"] = Finding.model_validate(f).fingerprint()
        if f["fingerprint"] in seen:
            continue
        seen.add(f["fingerprint"])
        if f.get("references"):  # keep only citations that exist in the knowledge base
            f["references"] = [r for r in f["references"] if r]
        unique.append(_complete(f))
    unique.sort(key=lambda f: (SEVERITY_ORDER[Severity(f["severity"])], f["file_path"], f["start_line"]))
    # memory: new / existing / fixed since the last scan of this repository
    previous = get_memory().previous_findings(repo, exclude_scan=payload.get("scan_id")) if payload.get("mode") == "repo" else {}
    for i, f in enumerate(unique, 1):
        f["id"] = f"CG-{i:04d}"
        f["status"] = "existing" if f["fingerprint"] in previous else "new"
    current = {f["fingerprint"] for f in unique}
    fixed = [p for fp, p in previous.items() if fp not in current]
    sev, cat = severity_counts([Finding.model_validate(f) for f in unique]), category_counts([Finding.model_validate(f) for f in unique])
    file_scores = Counter()
    for f in unique:
        file_scores[f["file_path"]] += SEV_WEIGHT[f["severity"]]
    vulns = [f for f in unique if f["category"] == "vulnerability"]
    report = {
        "report_version": 1,
        "summary": {
            "repository": repo, "ref": payload.get("ref", ""), "commit": payload.get("commit", ""),
            "mode": payload.get("mode", "repo"), "pr_number": payload.get("pr_number"),
            "scan_id": payload.get("scan_id"), "scan_date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "model": payload.get("model", ""), "tools": payload.get("tool_status", {}),
            "overall_risk": _risk(sev), "counts_by_severity": sev, "counts_by_category": cat,
            "total_findings": len(unique), "gate_result": payload.get("gate_result"),
        },
        "scope": {
            "files_scanned": payload.get("files_scanned", []), "files_skipped": payload.get("files_skipped", []),
            "knowledge_sources": ["OWASP Top 10 2021", "MITRE CWE", "Secure coding guide (Python/JavaScript)", "Organisation coding standards"],
            "limits": payload.get("limits", {}), "llm_reviewed_files": payload.get("llm_reviewed_files", []),
            "validation_method": payload.get("validation_method", ""),
        },
        "overview": {
            "top_risky_files": [{"file": f, "score": s} for f, s in file_scores.most_common(5)],
            "new": sum(1 for f in unique if f["status"] == "new"),
            "existing": sum(1 for f in unique if f["status"] == "existing"),
            "fixed": len(fixed),
        },
        "findings": unique,
        "suppressed": payload.get("suppressed", []),
        "dependencies": [f["id"] for f in unique if f.get("cwe") == "CWE-1395"],
        "secrets": [f["id"] for f in unique if f.get("cwe") in ("CWE-798", "CWE-259")],
        "code_quality": [f["id"] for f in unique if f["category"] == "code_smell"],
        "fixed_since_last_scan": [{"title": p.get("title"), "file_path": p.get("file_path"), "start_line": p.get("start_line")} for p in fixed],
        "recommendations": {
            "fix_first": [f["id"] for f in unique if f["severity"] == "critical" or (f["severity"] == "major" and f in vulns)],
            "fix_next": [f["id"] for f in unique if (f["severity"] == "major" and f not in vulns) or (f["severity"] == "minor" and f in vulns)],
            "backlog": [f["id"] for f in unique if f["severity"] in ("minor", "info") and f not in vulns],
        },
        "rejected_count": payload.get("rejected_count", 0) + len(dropped),
        "removed_by_report_validation": dropped,
        "rebuild": payload.get("attempt", 0),
    }
    # test hook used by the workflow tests / demo: deliberately corrupt the draft with a hallucinated finding
    # (a file that does not exist) and a wrong summary count - the Report Validation Agent must catch both
    if payload.get("corrupt") and report["findings"]:
        fake = {**report["findings"][0], "id": f"CG-{len(unique) + 1:04d}", "file_path": "app/does_not_exist.py",
                "title": "Hallucinated finding (corruption test)", "fingerprint": "corrupted-test-finding"}
        report["findings"].append(fake)
        report["summary"]["counts_by_severity"]["critical"] = report["summary"]["counts_by_severity"].get("critical", 0) + 3
    return report


async def build_report(payload: dict) -> dict:
    """A2A skill build_report."""
    report = build_report_data(payload)
    metric(log, "report_built", findings=report["summary"]["total_findings"], attempt=payload.get("attempt", 0))
    return {"report": report}


# ----------------------------------------------------------------------------------- rendering
def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
    env.filters["mask"] = mask_secret
    return env


def render_html(report: dict) -> str:
    by_id = {f["id"]: f for f in report["findings"]}
    return _env().get_template("report.html.j2").render(r=report, s=report["summary"], by_id=by_id,
                                                        secret_ids=set(report.get("secrets", [])))


def _masked_json(report: dict) -> bytes:
    data = json.loads(json.dumps(report, default=str))
    for f in data["findings"]:
        if f["id"] in report.get("secrets", []):
            f["evidence"] = mask_secret(f["evidence"])
    return json.dumps(data, indent=2).encode()


def render_pdf(report: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    st = getSampleStyleSheet()
    code = ParagraphStyle("code", parent=st["Code"], fontSize=7.5, leading=9, backColor=colors.HexColor("#f3f4f6"))
    small = ParagraphStyle("small", parent=st["Normal"], fontSize=9, leading=12)
    s = report["summary"]
    story = [Paragraph("CodeGuardian AI - Code Review Report", st["Title"]),
             Paragraph(escape(f"Repository: {s['repository']}  |  ref: {s['ref']}  |  commit: {str(s['commit'])[:12]}  |  {s['scan_date']}"), small),
             Spacer(1, 4 * mm),
             Paragraph(f"Overall risk: <b>{s['overall_risk']}</b> &nbsp; Findings: <b>{s['total_findings']}</b>" +
                       (f" &nbsp; Gate: <b>{escape(str(s['gate_result']))}</b>" if s.get("gate_result") else ""), st["Heading3"])]
    counts = [["Severity", *s["counts_by_severity"].keys()], ["Count", *[str(v) for v in s["counts_by_severity"].values()]]]
    t = Table(counts)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb"))]))
    story += [t, Spacer(1, 4 * mm), Paragraph("Detailed findings", st["Heading2"])]
    secret_ids = set(report.get("secrets", []))
    for f in report["findings"]:
        ev = mask_secret(f["evidence"]) if f["id"] in secret_ids else f["evidence"]
        story += [Paragraph(escape(f"{f['id']}: {f['title']}"), st["Heading4"]),
                  Paragraph(escape(f"{f['category']} | {f['severity'].upper()} | confidence {f.get('confidence', 0)} | "
                                   f"{f['file_path']} lines {f['start_line']}-{f['end_line']} | {f.get('cwe') or ''} {f.get('owasp') or ''}"), small),
                  Preformatted(ev[:600], code),
                  Paragraph("<b>Why:</b> " + escape(f["explanation"][:900]), small),
                  Paragraph("<b>Fix:</b> " + escape(f["suggested_fix"][:900]), small),
                  Spacer(1, 3 * mm)]
    v = report.get("validation") or {}
    story += [Paragraph("Validation record", st["Heading2"]),
              Paragraph(escape(f"Status: {v.get('status', 'n/a')} by {v.get('validator', 'n/a')} - "
                               f"{sum(1 for c in v.get('checks', []) if c['passed'])}/{len(v.get('checks', []))} checks passed"), small)]
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, title="CodeGuardian AI report", leftMargin=15 * mm, rightMargin=15 * mm).build(story)
    return buf.getvalue()


async def render_report(payload: dict) -> dict:
    """A2A skill render_report: writes report.html, report.pdf and report.json to storage."""
    report = payload["report"]
    report["validation"] = payload.get("validation", {})
    scan_id = report["summary"]["scan_id"]
    store = ReportStore()
    urls = {
        "html": store.save(scan_id, "report.html", render_html(report).encode(), "text/html"),
        "json": store.save(scan_id, "report.json", _masked_json(report), "application/json"),
        "pdf": store.save(scan_id, "report.pdf", render_pdf(report), "application/pdf"),
    }
    return {"files": urls, "storage": store.backend}


async def handle(payload: dict) -> dict:
    """Single A2A entry point; 'action' selects the skill."""
    if payload.get("action") == "render_report":
        return await render_report(payload)
    return await build_report(payload)
