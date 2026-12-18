"""Orchestrator workflow (Phase 8): the agents become one governed LangGraph workflow.

  START -> prepare_repo -> [fan-out: scan_group x N in parallel] -> validate_findings -> build_report
        -> validate_report --approved--> decide_pr (PR mode) -> publish -> (blocked PR) human_review -> END
                           --approved--> publish (repository mode) -> END
                           --rejected, retries left--> build_report      (max 2 rebuilds)
                           --rejected, no retries----> fail (fail closed) -> END
  Any error or time-budget overrun routes to 'fail'.

Each agent is called over A2A (or in-process during development); tools over MCP.
State is checkpointed (SQLite) so a run survives restarts, and the human_review node pauses with
interrupt() until a reviewer approves an override or keeps the block.
"""
from __future__ import annotations

import operator
import re
import time
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common import mcp_client, notify
from common.a2a_util import call_agent
from common.config import get_settings
from common.llm import model_name
from common.log import correlation_id, current_repo, event, get_logger, metric
from common.memory import get_memory
from services.pr_gate_agent import agent as pr_gate
from services.report_agent import agent as report_agent
from services.report_validator_agent import agent as report_validator
from services.scanner_agent import agent as scanner
from services.validator_agent import agent as validator

log = get_logger("orchestrator")
MAX_REBUILDS = 2


def _merge_dict(a: dict | None, b: dict | None) -> dict:
    return {**(a or {}), **(b or {})}


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    sha: str
    mode: str  # repo | pr
    pr_number: int | None
    installation_id: str
    options: dict
    deadline: float
    repo_id: str
    source_repo: str
    commit: str
    file_inventory: list[str]
    files_skipped: list[str]
    groups: list[list[str]]
    candidate_findings: Annotated[list, operator.add]  # reducer: parallel scan groups are merged
    tool_status: Annotated[dict, _merge_dict]
    llm_reviewed: Annotated[list, operator.add]
    tokens: Annotated[int, operator.add]
    validated_findings: list[dict]
    rejected: list[dict]
    suppressed: list[dict]
    validation_method: str
    report_draft: dict
    report_status: str
    report_validation: dict
    defects: list[dict]
    retry_count: int
    decision: dict
    check_run_id: int
    report_files: dict
    errors: Annotated[list, operator.add]
    failed: Annotated[bool, operator.or_]  # parallel scan groups may both report a failure
    status: str


# ------------------------------------------------------------------ helpers
def _agents():
    s = get_settings()
    return {
        "scanner": (s.scanner_a2a_url, scanner.scan_files),
        "validator": (s.validator_a2a_url, validator.validate_findings),
        "report": (s.report_a2a_url, report_agent.handle),
        "report_validator": (s.report_validator_a2a_url, report_validator.validate_report),
        "pr_gate": (s.prgate_a2a_url, pr_gate.handle),
    }


async def _call(name: str, payload: dict, state: ScanState) -> dict:
    correlation_id.set(state["scan_id"])
    current_repo.set(str(state.get("repo") or ""))
    url, local = _agents()[name]
    return await call_agent(url, local, {**payload, "scan_id": state["scan_id"]}, agent=name)


def _progress(state: ScanState, status: str, **extra) -> None:
    get_memory().update_run(state["scan_id"], status=status, **extra)


def _over_budget(state: ScanState) -> bool:
    return time.time() > state.get("deadline", float("inf"))


def _src(state: ScanState) -> dict:
    return {"source_repo": state.get("source_repo", ""), "ref": state.get("ref", ""), "sha": state.get("sha", "")}


def _neighbours(inventory: list[str], changed: list[str], contents: dict[str, str]) -> list[str]:
    """Files that import a changed module (so a change to a shared function is checked where it is used)."""
    mods = {re.sub(r"\.py$", "", c).replace("/", ".").split(".")[-1] for c in changed if c.endswith(".py")}
    out = []
    for f, text in contents.items():
        if f not in changed and any(re.search(rf"\b(import|from)\s+[\w.]*\b{re.escape(m)}\b", text) or
                                    re.search(rf"from\s+[\w.]*\s+import\s+[^\n]*\b{re.escape(m)}\b", text) for m in mods):
            out.append(f)
    return out


# ------------------------------------------------------------------ nodes
async def prepare_repo(state: ScanState) -> dict:
    correlation_id.set(state["scan_id"])
    current_repo.set(str(state.get("repo") or ""))
    s = get_settings()
    _progress(state, "preparing")
    try:
        repo, sha, changed, check_run_id = state["repo"], state.get("sha", ""), None, 0
        source_repo = repo
        if state["mode"] == "pr":
            inst = state.get("installation_id", "")
            pr = await mcp_client.call_tool("github", "get_pull_request", {"repo": repo, "number": state["pr_number"], "installation_id": inst})
            sha, source_repo = pr["head_sha"], pr["head_repo"]
            created = await mcp_client.call_tool("github", "create_check_run", {
                "repo": repo, "sha": sha, "summary": "CodeGuardian AI is scanning this pull request...",
                "details_url": f"{s.public_base_url}/scans/{state['scan_id']}", "installation_id": inst})
            check_run_id = int(created.get("check_run_id", 0) or 0)
            files = await mcp_client.call_tool("github", "list_pr_files", {"repo": repo, "number": state["pr_number"], "installation_id": inst})
            changed = [f["filename"] for f in files if f["status"] != "removed"]
        prep = await mcp_client.call_tool("repo", "prepare_repo", {"repo": source_repo, "ref": state.get("ref") or "main", "sha": sha})
        inventory = await mcp_client.call_tool("repo", "list_files", {"repo_id": prep["repo_id"]})
        skipped: list[str] = []
        if changed is not None:  # PR mode: changed files plus the files that depend on them
            contents = {f: await mcp_client.call_tool("repo", "read_file", {"repo_id": prep["repo_id"], "path": f, "start": 1, "end": 400})
                        for f in inventory if f.endswith(".py")}
            in_scope = [f for f in changed if f in inventory]
            targets = in_scope + _neighbours(inventory, in_scope, contents)
            skipped = [f for f in changed if f not in inventory]  # docs, images, ...
        else:
            targets = inventory
        if len(targets) > s.max_files:
            skipped += targets[s.max_files:]
            targets = targets[: s.max_files]
        size = max(1, s.files_per_group)
        groups = [targets[i:i + size] for i in range(0, len(targets), size)]
        _progress(state, "scanning", commit=prep["commit"], files=len(targets), sha=sha)
        return {"repo_id": prep["repo_id"], "commit": prep["commit"], "sha": sha, "source_repo": source_repo,
                "file_inventory": targets, "files_skipped": skipped, "groups": groups, "check_run_id": check_run_id,
                "retry_count": 0}
    except Exception as e:
        log.exception("prepare_repo failed")
        return {"failed": True, "errors": [f"prepare_repo: {e}"]}


def fan_out(state: ScanState):
    """One parallel scan_group task per group of files (LangGraph Send)."""
    if state.get("failed"):
        return "fail"
    if not state.get("groups"):
        return "validate_findings"
    s = get_settings()
    total = sum(len(g) for g in state["groups"]) or 1
    return [Send("scan_group", {**state, "group": g, "llm_file_quota": max(1, round(s.max_llm_files * len(g) / total))})
            for g in state["groups"]]


async def scan_group(state: dict) -> dict:
    try:
        res = await _call("scanner", {"repo_id": state["repo_id"], "files": state["group"], "mode": state["mode"],
                                      "llm_file_quota": state["llm_file_quota"], **_src(state)}, state)
        return {"candidate_findings": res["findings"], "tool_status": res.get("tool_status", {}),
                "llm_reviewed": res.get("llm_reviewed_files", []), "tokens": res.get("tokens", 0)}
    except Exception as e:
        log.exception("scan_group failed")
        return {"failed": True, "errors": [f"scan: {e}"]}


async def validate_findings(state: ScanState) -> dict:
    if state.get("failed") or _over_budget(state):
        return {"failed": True, "errors": [] if state.get("failed") else ["time budget exceeded during scan"]}
    _progress(state, "validating", candidates=len(state.get("candidate_findings", [])))
    try:
        res = await _call("validator", {"repo_id": state["repo_id"], "repo": state["repo"],
                                        "findings": state.get("candidate_findings", []), **_src(state)}, state)
        return {"validated_findings": res["validated"], "rejected": res["rejected"], "suppressed": res["suppressed"],
                "validation_method": res.get("method", "")}
    except Exception as e:
        log.exception("validate_findings failed")
        return {"failed": True, "errors": [f"validate_findings: {e}"]}


async def build_report(state: ScanState) -> dict:
    if state.get("failed") or _over_budget(state):
        return {"failed": True, "errors": [] if state.get("failed") else ["time budget exceeded"]}
    attempt = state.get("retry_count", 0)
    _progress(state, "reporting" if not attempt else f"rebuilding report (attempt {attempt + 1})")
    corrupt = (state.get("options") or {}).get("corrupt_report")  # demo/test hook: "once" or "always"
    s = get_settings()
    try:
        res = await _call("report", {
            "action": "build_report", "repo": state["repo"], "ref": state.get("ref"), "commit": state.get("commit"),
            "mode": state["mode"], "pr_number": state.get("pr_number"), "validated": state.get("validated_findings", []),
            "suppressed": state.get("suppressed", []), "rejected_count": len(state.get("rejected", [])),
            "tool_status": state.get("tool_status", {}), "files_scanned": state.get("file_inventory", []),
            "files_skipped": state.get("files_skipped", []), "llm_reviewed_files": state.get("llm_reviewed", []),
            "validation_method": state.get("validation_method", ""), "model": model_name(),
            "limits": {"MAX_FILES": s.max_files, "MAX_LLM_FILES": s.max_llm_files, "MAX_TOKENS_PER_FILE": s.max_tokens_per_file,
                       "SCAN_TIMEOUT_SECONDS": s.scan_timeout_seconds},
            "defects": state.get("defects", []), "attempt": attempt,
            "corrupt": corrupt == "always" or (corrupt == "once" and attempt == 0)}, state)
        return {"report_draft": res["report"]}
    except Exception as e:
        log.exception("build_report failed")
        return {"failed": True, "errors": [f"build_report: {e}"]}


async def validate_report(state: ScanState) -> dict:
    if state.get("failed"):
        return {}
    try:
        res = await _call("report_validator", {"repo_id": state["repo_id"], "report": state["report_draft"], **_src(state)}, state)
    except Exception as e:
        log.exception("validate_report failed")
        return {"failed": True, "errors": [f"validate_report: {e}"]}
    out = {"report_status": res["status"], "report_validation": res, "defects": res["defects"]}
    if res["status"] != "approved":
        out["retry_count"] = state.get("retry_count", 0) + 1
        log.warning("Report rejected (%d defects): %s", len(res["defects"]), "; ".join(d["message"] for d in res["defects"][:3]))
    return out


def route_after_report_check(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    if state.get("report_status") == "approved":
        return "decide_pr" if state["mode"] == "pr" else "publish"
    return "build_report" if state.get("retry_count", 0) < MAX_REBUILDS else "fail"


async def decide_pr(state: ScanState) -> dict:
    try:
        gate = await _call("pr_gate", {"action": "decide_pr", "findings": state["report_draft"]["findings"]}, state)
        return {"decision": gate}
    except Exception as e:
        return {"failed": True, "errors": [f"decide_pr: {e}"]}


async def publish(state: ScanState) -> dict:
    if state.get("failed"):
        return {}
    report = dict(state["report_draft"])
    if state.get("decision"):
        report["summary"] = {**report["summary"], "gate_result": state["decision"]}
    try:
        rendered = await _call("report", {"action": "render_report", "report": report,
                                          "validation": state.get("report_validation", {})}, state)
    except Exception as e:
        return {"failed": True, "errors": [f"render_report: {e}"]}
    mem = get_memory()
    mem.save_findings(state["repo"], state["scan_id"], report["findings"])
    decision = (state.get("decision") or {}).get("decision")
    status = "completed" if state["mode"] == "repo" else ("blocked" if decision == "block" else "approved")
    report_url = f"{get_settings().public_base_url}/scans/{state['scan_id']}/report.html"
    if state["mode"] == "pr":
        try:
            await _call("pr_gate", {"action": "publish_result", "gate": state["decision"], "findings": report["findings"],
                                    "repo": state["repo"], "pr_number": state["pr_number"], "sha": state["sha"],
                                    "installation_id": state.get("installation_id", ""), "check_run_id": state.get("check_run_id", 0),
                                    "report_url": report_url}, state)
        except Exception as e:
            log.exception("publishing to GitHub failed")
            return {"failed": True, "errors": [f"publish_result: {e}"]}
    sev = report["summary"]["counts_by_severity"]
    _progress(state, "awaiting human review" if status == "blocked" else status, report_files=rendered["files"],
              counts=sev, decision=decision, total=report["summary"]["total_findings"],
              rejected=len(state.get("rejected", [])), candidates=len(state.get("candidate_findings", [])),
              suppressed=len(report.get("suppressed", [])), tokens=state.get("tokens", 0),
              rebuilds=state.get("retry_count", 0), finished=time.time())
    started = state.get("deadline", time.time()) - get_settings().scan_timeout_seconds
    metric(log, "scan_finished", mode=state["mode"], status=status, decision=decision or "none", repo=state["repo"],
           findings=report["summary"]["total_findings"], candidates=len(state.get("candidate_findings", [])),
           rejected=len(state.get("rejected", [])), suppressed=len(report.get("suppressed", [])), tokens=state.get("tokens", 0),
           rebuilds=state.get("retry_count", 0), duration_seconds=round(time.time() - started, 1), **sev)
    await notify.scan_finished(state["scan_id"], state["mode"], state["repo"], decision, sev, report["summary"]["total_findings"],
                               state.get("pr_number"), len((state.get("decision") or {}).get("blocking", [])))
    return {"report_files": rendered["files"], "status": status}


def route_after_publish(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    return "human_review" if state.get("status") == "blocked" else END


async def human_review(state: ScanState) -> dict:
    """Human-in-the-loop: the run pauses here (checkpointed) until a reviewer decides."""
    answer: Any = interrupt({"scan_id": state["scan_id"], "question": "PR blocked. Approve an override (reason required) or keep the block?",
                             "blocking": (state.get("decision") or {}).get("blocking", [])})
    action = answer.get("action") if isinstance(answer, dict) else "keep"
    event(log, "human_review", review_action="override" if action == "override" else "keep_block", repo=state["repo"],
          pr_number=state.get("pr_number"), reviewer=str((answer or {}).get("user", "")) if isinstance(answer, dict) else "",
          blocking=len((state.get("decision") or {}).get("blocking", [])))
    if not isinstance(answer, dict) or answer.get("action") != "override":
        _progress(state, "blocked", review="block kept by reviewer")
        return {"status": "blocked"}
    get_memory().add_override(state["scan_id"], state["repo"], state.get("pr_number"), answer["user"], answer["reason"])
    try:
        await _call("pr_gate", {"action": "publish_result", "gate": state["decision"], "findings": state["report_draft"]["findings"],
                                "repo": state["repo"], "pr_number": state["pr_number"], "sha": state["sha"],
                                "installation_id": state.get("installation_id", ""), "check_run_id": 0,
                                "override": {"user": answer["user"], "reason": answer["reason"]},
                                "report_url": f"{get_settings().public_base_url}/scans/{state['scan_id']}/report.html"}, state)
    except Exception as e:
        log.exception("publishing override failed")
        return {"errors": [f"override publish: {e}"]}
    _progress(state, "approved by override", override={"user": answer["user"], "reason": answer["reason"]})
    return {"status": "approved_by_override"}


async def fail(state: ScanState) -> dict:
    """Fail closed: never approve when something went wrong."""
    errors = state.get("errors") or []
    if state.get("report_status") == "rejected":
        errors = errors + ["report validation failed after %d rebuilds: %s" % (
            state.get("retry_count", 0), "; ".join(d["message"] for d in state.get("defects", [])[:5]))]
    reason = "; ".join(errors) or "unknown error"
    log.error("Scan failed (fail closed): %s", reason)
    if state["mode"] == "pr" and state.get("sha"):
        try:
            gate = pr_gate.decide([], scan_ok=False, failure_reason=reason[:300]).model_dump(mode="json")
            await _call("pr_gate", {"action": "publish_result", "gate": gate, "findings": [], "repo": state["repo"],
                                    "pr_number": state["pr_number"], "sha": state["sha"], "check_run_id": state.get("check_run_id", 0),
                                    "installation_id": state.get("installation_id", "")}, state)
        except Exception as e:
            log.warning("could not post the failure to GitHub: %s", e)
    _progress(state, "failed", error=reason, finished=time.time(), decision="block" if state["mode"] == "pr" else None)
    metric(log, "scan_failed", mode=state["mode"], repo=state.get("repo", ""), reason=reason[:300])
    await notify.scan_failed(state["scan_id"], state["mode"], state.get("repo", ""), reason)
    return {"status": "failed", "errors": errors}


def build_graph(checkpointer=None):
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan_group", scan_group), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report), ("decide_pr", decide_pr),
                     ("publish", publish), ("human_review", human_review), ("fail", fail)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan_group", "validate_findings", "fail"])
    g.add_edge("scan_group", "validate_findings")
    g.add_edge("validate_findings", "build_report")
    g.add_edge("build_report", "validate_report")
    g.add_conditional_edges("validate_report", route_after_report_check,
                            {"decide_pr": "decide_pr", "publish": "publish", "build_report": "build_report", "fail": "fail"})
    g.add_edge("decide_pr", "publish")
    g.add_conditional_edges("publish", route_after_publish, {"human_review": "human_review", "fail": "fail", END: END})
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)
