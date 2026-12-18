"""Prometheus metrics for every CodeGuardian service (scraped from GET /metrics, shown in Grafana).

Most numbers come from the structured `metric(...)` events the agents already log (common.log.metric calls
`record_event` below), so agents need no Prometheus code of their own. Agent calls, MCP tool calls and HTTP
requests are timed where they happen (a2a_util.call_agent, mcp_client.call_tool, orchestrator middleware).

Each service process has its own counters; Prometheus scrapes all of them and Grafana adds them up.
If prometheus_client is not installed, everything here becomes a no-op.
"""
from __future__ import annotations

import logging
import time
from contextlib import contextmanager

try:
    from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

    ENABLED = True
except ImportError:  # pragma: no cover - metrics are optional
    ENABLED = False
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"

P = "codeguardian_"

if ENABLED:
    # --- scans (orchestrator) ---
    SCANS = Counter(P + "scans_total", "Scans finished, by mode (repo/pr), final status and PR decision",
                    ["mode", "status", "decision"])
    SCAN_SECONDS = Histogram(P + "scan_duration_seconds", "Time from scan start to finish", ["mode"],
                             buckets=(1, 5, 10, 20, 30, 60, 120, 300, 600, 1200))
    SCANS_RUNNING = Gauge(P + "scans_in_progress", "Scans currently running")
    FINDINGS = Counter(P + "findings_total", "Findings in final reports, by severity", ["severity"])
    PR_DECISIONS = Counter(P + "pr_decisions_total", "PR gate decisions (block / approve / approve_with_warnings)",
                           ["decision"])
    OVERRIDES = Counter(P + "human_overrides_total", "Human reviewer decisions on blocked PRs", ["action"])
    REPORT_REBUILDS = Counter(P + "report_rebuilds_total", "Reports sent back by the Report Validation agent and rebuilt")
    # --- agents ---
    AGENT_CALLS = Counter(P + "agent_calls_total", "Calls from the orchestrator to an agent", ["agent", "outcome"])
    AGENT_SECONDS = Histogram(P + "agent_call_duration_seconds", "Agent call time", ["agent"],
                              buckets=(0.1, 0.5, 1, 2, 5, 10, 30, 60, 120, 300))
    SCANNED_FILES = Counter(P + "scanned_files_total", "Files scanned by the Scanner agent")
    SCANNER_FINDINGS = Counter(P + "scanner_findings_total", "Candidate findings from the Scanner, by source",
                               ["source"])
    VALIDATION = Counter(P + "validation_findings_total", "Code Validation agent results per finding", ["outcome"])
    REPORT_CHECKS = Counter(P + "report_validations_total", "Report Validation agent verdicts", ["status", "validator"])
    GATE_EVALS = Counter(P + "gate_evaluations_total", "PR Gate agent evaluations", ["decision"])
    # --- AI model ---
    LLM_CALLS = Counter(P + "llm_calls_total", "Calls to Azure OpenAI", ["agent"])
    LLM_TOKENS = Counter(P + "llm_tokens_total", "Tokens used on Azure OpenAI (cost)", ["agent"])
    # --- MCP tools ---
    TOOL_CALLS = Counter(P + "mcp_tool_calls_total", "MCP tool calls", ["server", "tool", "outcome"])
    TOOL_SECONDS = Histogram(P + "mcp_tool_duration_seconds", "MCP tool call time", ["server", "tool"],
                             buckets=(0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120))
    # --- HTTP API ---
    HTTP = Counter(P + "http_requests_total", "HTTP requests to the API", ["method", "route", "status"])
    HTTP_SECONDS = Histogram(P + "http_request_duration_seconds", "HTTP request time", ["method", "route"],
                             buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5))


    # Start the known series at 0: Prometheus' increase() cannot see a counter whose first value is already 1,
    # so without this the first failed scan / first override would show as 0 on the dashboard.
    for _mode, _status, _dec in [("repo", "completed", "none"), ("repo", "failed", "none"), ("pr", "approved", "approve"),
                                 ("pr", "approved", "approve_with_warnings"), ("pr", "blocked", "block"),
                                 ("pr", "approved by override", "block"), ("pr", "failed", "block")]:
        SCANS.labels(_mode, _status, _dec)
    for _sev in ("critical", "major", "minor", "info"):
        FINDINGS.labels(_sev)
    for _dec in ("block", "approve", "approve_with_warnings"):
        PR_DECISIONS.labels(_dec)
        GATE_EVALS.labels(_dec)
    for _act in ("override", "keep"):
        OVERRIDES.labels(_act)
    for _agent in ("scanner", "validator", "report", "report_validator", "pr_gate"):
        for _out in ("success", "retry", "failure"):
            AGENT_CALLS.labels(_agent, _out)
    for _agent in ("scanner", "validator", "report_validator"):
        LLM_TOKENS.labels(_agent)
    for _agent in ("scanner", "validator"):
        LLM_CALLS.labels(_agent)
    for _out in ("validated", "rejected", "suppressed"):
        VALIDATION.labels(_out)
    for _src in ("static_tools", "llm"):
        SCANNER_FINDINGS.labels(_src)


def _n(v) -> float:
    try:
        return max(float(v or 0), 0.0)
    except (TypeError, ValueError):
        return 0.0


def record_event(name: str, values: dict) -> None:
    """Turn a structured metric event (common.log.metric) into Prometheus numbers."""
    if not ENABLED:
        return
    try:
        if name == "scan_group":
            SCANNED_FILES.inc(_n(values.get("files")))
            SCANNER_FINDINGS.labels("static_tools").inc(_n(values.get("static")))
            SCANNER_FINDINGS.labels("llm").inc(_n(values.get("llm")))
            LLM_CALLS.labels("scanner").inc(_n(values.get("llm_calls")))
            LLM_TOKENS.labels("scanner").inc(_n(values.get("tokens")))
        elif name == "validation":
            for k in ("validated", "rejected", "suppressed"):
                VALIDATION.labels(k).inc(_n(values.get(k)))
            LLM_TOKENS.labels("validator").inc(_n(values.get("tokens")))
            LLM_CALLS.labels("validator").inc(_n(values.get("llm_calls")))
        elif name == "report_built":
            if _n(values.get("attempt")) > 0:
                REPORT_REBUILDS.inc()
        elif name == "report_validation":
            REPORT_CHECKS.labels(str(values.get("status")), str(values.get("validator", "rules"))).inc()
            LLM_TOKENS.labels("report_validator").inc(_n(values.get("tokens")))
        elif name == "gate_decision":
            GATE_EVALS.labels(str(values.get("decision"))).inc()
        elif name == "scan_finished":
            for sev in ("critical", "major", "minor", "info"):
                FINDINGS.labels(sev).inc(_n(values.get(sev)))
    except Exception:  # metrics must never break a scan
        pass


def record_scan(run: dict, count_scan: bool = True, count_decision: bool = True, observe_time: bool = True) -> None:
    """Called when a scan's workflow stops: when it ends (any outcome), or when a blocked PR pauses for review
    (then only the PR decision is counted; the scan is counted when the reviewer's decision finishes it)."""
    if not ENABLED or not run:
        return
    mode = run.get("mode") or "repo"
    decision = run.get("decision") or "none"
    if count_scan:
        SCANS.labels(mode, run.get("status") or "unknown", decision).inc()
    if observe_time and run.get("started"):  # automated time only - not the wait for a human reviewer
        SCAN_SECONDS.labels(mode).observe(max((run.get("finished") or time.time()) - run["started"], 0))
    if count_decision and mode == "pr" and run.get("decision"):
        PR_DECISIONS.labels(decision).inc()


def _event(name: str, ok: bool, start: float, **values) -> None:
    """One log line per agent run / MCP tool call, for the Kibana "Agents and MCP tools" dashboard."""
    from common.log import current_repo, event, get_logger

    values.setdefault("repo", current_repo.get())
    event(get_logger("telemetry"), name, logging.INFO if ok else logging.WARNING,
          outcome="success" if ok else "failure", duration_ms=round((time.perf_counter() - start) * 1000, 2) + 0.0, **values)


@contextmanager
def timed_agent_call(agent: str, action: str = "run"):
    from common.log import current_agent

    start = time.perf_counter()
    ok = False
    token = current_agent.set(agent)
    err = {}
    try:
        yield
        ok = True
    except BaseException as e:
        err = {"error_type": type(e).__name__, "error_detail": str(e)[:300]}
        raise
    finally:
        current_agent.reset(token)
        _event("agent_completed", ok, start, agent=agent, action=action, **err)
        if ENABLED:
            AGENT_CALLS.labels(agent, "success" if ok else "failure").inc()
            AGENT_SECONDS.labels(agent).observe(time.perf_counter() - start)


def agent_retry(agent: str) -> None:
    if ENABLED:
        AGENT_CALLS.labels(agent, "retry").inc()


@contextmanager
def timed_tool_call(server: str, tool: str, repo: str = ""):
    start = time.perf_counter()
    ok = False
    err = {}
    try:
        yield
        ok = True
    except BaseException as e:
        err = {"error_type": type(e).__name__, "error_detail": str(e)[:300]}
        raise
    finally:
        extra = {"repo": repo} if repo else {}
        extra.update(err)
        _event("mcp_tool_call", ok, start, mcp_server=server, mcp_tool=tool, **extra)
        if ENABLED:
            TOOL_CALLS.labels(server, tool, "success" if ok else "failure").inc()
            TOOL_SECONDS.labels(server, tool).observe(time.perf_counter() - start)


def record_http(method: str, route: str, status: int, seconds: float) -> None:
    if ENABLED:
        HTTP.labels(method, route, str(status)).inc()
        HTTP_SECONDS.labels(method, route).observe(seconds)


def scans_running(delta: int) -> None:
    if ENABLED:
        SCANS_RUNNING.inc(delta)


def override(action: str) -> None:
    if ENABLED:
        OVERRIDES.labels(action).inc()


def exposition() -> tuple[bytes, str]:
    """Body and content type for GET /metrics."""
    if not ENABLED:
        return b"# prometheus_client is not installed\n", CONTENT_TYPE_LATEST
    return generate_latest(), CONTENT_TYPE_LATEST
