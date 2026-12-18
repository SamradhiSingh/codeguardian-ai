"""PR Gate Agent (Phase 10): applies the gate policy (section 4.4) and publishes the result to GitHub.

The decision is made by CODE, not by the LLM - simple, deterministic and auditable:
  * any critical or major vulnerability, bug or error           -> BLOCK
  * only minor findings or code smells                          -> APPROVE with warnings
  * no findings                                                 -> APPROVE
  * scan failed, timed out, or report validation failed         -> BLOCK (fail closed)
  * reviewer override                                           -> APPROVE (recorded in memory)
"""
from __future__ import annotations

from common import mcp_client
from common.log import get_logger, metric
from common.models import Decision, GateResult, severity_counts, to_models_safe

log = get_logger("pr-gate")
BLOCKING_CATEGORIES = {"vulnerability", "bug", "error"}
BLOCKING_SEVERITIES = {"critical", "major"}


def decide(findings: list[dict], scan_ok: bool = True, failure_reason: str = "") -> GateResult:
    if not scan_ok:
        return GateResult(decision=Decision.BLOCK, reason=f"Fail closed: {failure_reason or 'scan did not complete'}. A human re-run is required.")
    counts = severity_counts(to_models_safe(findings))
    blocking = [f for f in findings if f["severity"] in BLOCKING_SEVERITIES and f["category"] in BLOCKING_CATEGORIES]
    if blocking:
        kinds = sorted({f"{f['severity']} {f['category']}" for f in blocking})
        return GateResult(decision=Decision.BLOCK, reason=f"{len(blocking)} blocking finding(s): {', '.join(kinds)}.",
                          blocking=[f["id"] for f in blocking], counts=counts)
    if findings:
        return GateResult(decision=Decision.APPROVE_WITH_WARNINGS,
                          reason=f"No blocking issues; {len(findings)} minor finding(s) or code smell(s) to review.", counts=counts)
    return GateResult(decision=Decision.APPROVE, reason="No findings.", counts=counts)


def _summary(gate: GateResult, findings: list[dict], report_url: str) -> str:
    c = gate.counts
    lines = [f"**CodeGuardian AI: {gate.decision.value.replace('_', ' ').upper()}**", "", gate.reason, "",
             f"| Critical | Major | Minor | Info |", "|---|---|---|---|",
             f"| {c.get('critical', 0)} | {c.get('major', 0)} | {c.get('minor', 0)} | {c.get('info', 0)} |", ""]
    show = [f for f in findings if f["id"] in gate.blocking] or findings[:10]
    for f in show[:15]:
        lines.append(f"- **{f['id']}** `{f['file_path']}:{f['start_line']}` {f['severity']} {f['category']}: {f['title']}")
    if report_url:
        lines += ["", f"Full report: {report_url}"]
    return "\n".join(lines)


def _annotations(findings: list[dict], gate: GateResult) -> list[dict]:
    level = {"critical": "failure", "major": "failure", "minor": "warning", "info": "notice"}
    chosen = [f for f in findings if f["id"] in gate.blocking] + [f for f in findings if f["id"] not in gate.blocking]
    return [{"path": f["file_path"], "start_line": f["start_line"], "end_line": f["end_line"],
             "annotation_level": level[f["severity"]], "title": f"{f['id']} {f['title']}"[:255],
             "message": f"{f['explanation']}\n\nFix: {f['suggested_fix']}"[:64000]} for f in chosen[:50]]


async def decide_pr(payload: dict) -> dict:
    """A2A skill decide_pr."""
    gate = decide(payload.get("findings", []), payload.get("scan_ok", True), payload.get("failure_reason", ""))
    metric(log, "gate_decision", decision=gate.decision.value, blocking=len(gate.blocking))
    return gate.model_dump(mode="json")


async def publish_result(payload: dict) -> dict:
    """A2A skill publish_result: check run / commit status + review + summary comment on the PR."""
    gate = GateResult.model_validate(payload["gate"])
    findings, repo, pr, sha = payload.get("findings", []), payload["repo"], payload["pr_number"], payload["sha"]
    inst, url = payload.get("installation_id", ""), payload.get("report_url", "")
    summary = _summary(gate, findings, url)
    if payload.get("override"):
        o = payload["override"]
        summary = f"**CodeGuardian AI: APPROVED BY OVERRIDE**\n\nOverridden by {o['user']}: {o['reason']}\n\n" + summary
    passed = gate.decision != Decision.BLOCK or bool(payload.get("override"))
    title = ("Approved by reviewer override" if payload.get("override") else
             "No blocking issues" if passed else f"Blocked: {len(gate.blocking) or 'scan'} blocking issue(s)")
    status = await mcp_client.call_tool("github", "report_status", {
        "repo": repo, "sha": sha, "conclusion": "success" if passed else "failure", "title": title, "summary": summary,
        "details_url": url, "annotations": _annotations(findings, gate), "check_run_id": int(payload.get("check_run_id") or 0),
        "installation_id": inst})
    review = await mcp_client.call_tool("github", "submit_review", {
        "repo": repo, "number": pr, "event": "APPROVE" if passed else "REQUEST_CHANGES", "body": summary, "installation_id": inst})
    return {"status": status, "review": review, "conclusion": "success" if passed else "failure"}


async def handle(payload: dict) -> dict:
    if payload.get("action") == "publish_result":
        return await publish_result(payload)
    return await decide_pr(payload)
