"""Orchestrator API (entry point): repository scans, PR webhook, reports, feedback, human override, metrics.

  POST /scans                      start a full repository scan        {"repo": "demo" | "owner/name" | git URL, "ref": "main"}
  GET  /scans, /scans/{id}         list runs / status, findings and trace of one run
  GET  /scans/{id}/report.(html|json|pdf)
  POST /webhooks/github            signed GitHub webhook (pull_request opened / synchronize / reopened)
  POST /prs/scan                   start a PR scan by hand                {"repo": "owner/name", "number": 12}
  POST /scans/{id}/override        reviewer approves a blocked PR (reason required) or keeps the block
  POST /feedback                   mark a finding false_positive / accepted_risk / fixed (long-term memory)
  GET  /agents                     A2A agent cards discovered from every agent service
  GET  /api/metrics                dashboard numbers for the web page (scans, duration, block rate, rejection rate, tokens)
  GET  /metrics                    Prometheus metrics (scraped by Prometheus, shown in Grafana)
Run: uvicorn services.orchestrator.main:app --port 8000
"""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from common.a2a_util import fetch_agent_card
from common.config import get_settings
from common.llm import model_name
from common.log import get_logger
from common.memory import get_memory
from common.models import ScanMode, ScanRequest
from common.storage import ReportStore
from services.orchestrator.service import ScanService
from services.orchestrator.webhook import PR_ACTIONS, verify_signature

log = get_logger("api")
service = ScanService()
STATIC = Path(__file__).resolve().parent / "static"
API_KEY = os.getenv("API_KEY", "")


@asynccontextmanager
async def lifespan(_app):
    await service.start()
    yield
    await service.stop()


app = FastAPI(title="CodeGuardian AI - Orchestrator", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def _http_metrics(request: Request, call_next):
    import time

    from common.metrics import record_http

    start = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        route = request.scope.get("route")
        path = getattr(route, "path", None) or "unmatched"  # template like /scans/{scan_id}: keeps label count small
        if path != "/metrics":
            record_http(request.method, path, status, time.perf_counter() - start)
        if path not in ("/metrics", "/health") and not path.startswith("/static"):
            from common.log import event, get_logger

            event(get_logger("api"), "http_request", http_method=request.method, route=path, http_status=status,
                  outcome="success" if status < 400 else "failure",
                  duration_ms=round((time.perf_counter() - start) * 1000, 2) + 0.0)


def require_key(x_api_key: str = Header(default="")):
    """Write endpoints need the API key when API_KEY is set (it always is on Azure)."""
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(401, "missing or wrong X-API-Key")


class ScanBody(BaseModel):
    repo: str = Field(examples=["demo"])
    ref: str = "main"
    corrupt_report: str | None = Field(default=None, description="Demo only: 'once' or 'always' corrupts the report draft")


class PRBody(BaseModel):
    repo: str
    number: int


class OverrideBody(BaseModel):
    action: str = Field(default="override", pattern="^(override|keep)$")
    user: str = Field(min_length=2)
    reason: str = Field(default="", max_length=500)


class FeedbackBody(BaseModel):
    scan_id: str
    finding_id: str
    decision: str = Field(pattern="^(false_positive|accepted_risk|fixed)$")
    user: str = Field(min_length=2)
    reason: str = Field(default="", max_length=500)


@app.get("/", response_class=HTMLResponse)
async def ui():
    return (STATIC / "index.html").read_text(encoding="utf-8")


@app.get("/health")
async def health():
    s = get_settings()
    return {"status": "ok", "model": model_name(), "memory": get_memory().kind, "reports": ReportStore().backend,
            "knowledge": "azure-ai-search" if s.search_endpoint else "local-index",
            "agents": "a2a" if s.scanner_a2a_url else "in-process", "mcp": "http" if s.repo_mcp_url else "in-process",
            "github": __import__("mcp_servers.github_mcp.server", fromlist=["x"]).github_mode() if not s.github_mcp_url else "via github-mcp",
            "report_validator": f"foundry:{s.foundry_agent_name}" if s.foundry_project_endpoint else "local"}


@app.post("/scans", dependencies=[Depends(require_key)])
async def start_scan(body: ScanBody):
    if body.repo != "demo" and not (body.repo.startswith("https://") or body.repo.count("/") == 1):
        raise HTTPException(400, "repo must be 'demo', 'owner/name' or an https Git URL")
    options = {"corrupt_report": body.corrupt_report} if body.corrupt_report else {}
    scan_id = await service.start_scan(ScanRequest(repo=body.repo, ref=body.ref, mode=ScanMode.REPO), options=options)
    return {"scan_id": scan_id, "status_url": f"/scans/{scan_id}"}


@app.get("/scans")
async def list_scans():
    return get_memory().list_runs(50)


@app.get("/scans/{scan_id}")
async def scan_status(scan_id: str):
    run = get_memory().get_run(scan_id)
    if not run:
        raise HTTPException(404, "unknown scan")
    try:
        detail = await service.state(scan_id)
    except Exception:
        detail = {}
    return {"run": run, "workflow": detail, "findings": await service.findings(scan_id)}


@app.get("/scans/{scan_id}/report.{fmt}")
async def report(scan_id: str, fmt: str):
    types = {"html": "text/html", "json": "application/json", "pdf": "application/pdf"}
    if fmt not in types:
        raise HTTPException(404)
    data = ReportStore().read(scan_id, f"report.{fmt}")
    if data is None:
        raise HTTPException(404, "report not ready")
    return Response(data, media_type=types[fmt])


@app.post("/scans/{scan_id}/override", dependencies=[Depends(require_key)])
async def override(scan_id: str, body: OverrideBody):
    run = get_memory().get_run(scan_id)
    if not run or run.get("mode") != "pr":
        raise HTTPException(404, "unknown PR run")
    state = await service.state(scan_id)
    if not state.get("interrupted"):
        raise HTTPException(409, "this run is not waiting for a human decision")
    if body.action == "override" and len(body.reason.strip()) < 5:
        raise HTTPException(400, "a reason is required to override a block")
    await service.resume(scan_id, body.model_dump())
    from common.metrics import override as count_override

    count_override(body.action)
    return {"ok": True}


@app.post("/notifications/slack/test", dependencies=[Depends(require_key)])
async def slack_test():
    """Send a test message to the Slack channel (SLACK_WEBHOOK_URL)."""
    from common import notify

    if not get_settings().slack_webhook_url:
        raise HTTPException(400, "SLACK_WEBHOOK_URL is not set in .env")
    ok = await notify.send("test", ":wave: CodeGuardian is connected", "Test message from the CodeGuardian orchestrator.")
    if not ok:
        raise HTTPException(502, "Slack did not accept the message - check the webhook URL (see the logs)")
    return {"ok": True}


@app.post("/feedback", dependencies=[Depends(require_key)])
async def feedback(body: FeedbackBody):
    run = get_memory().get_run(body.scan_id)
    findings = await service.findings(body.scan_id)
    f = next((x for x in findings if x["id"] == body.finding_id), None)
    if not run or not f:
        raise HTTPException(404, "unknown scan or finding")
    rec = get_memory().add_feedback(run["repo"], f["fingerprint"], body.decision, body.user, body.reason,
                                    {k: f[k] for k in ("title", "file_path", "start_line", "rule_id")})
    return {"ok": True, "feedback": rec}


@app.post("/prs/scan", dependencies=[Depends(require_key)])
async def scan_pr(body: PRBody):
    scan_id = await service.start_scan(ScanRequest(repo=body.repo, ref="", mode=ScanMode.PR, pr_number=body.number))
    return {"scan_id": scan_id}


@app.post("/webhooks/github")
async def github_webhook(request: Request):
    body = await request.body()
    secret = get_settings().webhook_secret
    if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256", "")):
        raise HTTPException(401, "bad signature")
    event = request.headers.get("X-GitHub-Event", "")
    if get_memory().seen_delivery(request.headers.get("X-GitHub-Delivery", "")):
        return {"status": "duplicate delivery ignored"}
    payload = json.loads(body or b"{}")
    if event == "ping":
        return {"status": "pong"}
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return {"status": "ignored", "event": event, "action": payload.get("action")}
    pr = payload["pull_request"]
    scan_id = await service.start_scan(
        ScanRequest(repo=payload["repository"]["full_name"], ref=pr["head"]["ref"], mode=ScanMode.PR, pr_number=pr["number"]),
        installation_id=str((payload.get("installation") or {}).get("id", "")), sha=pr["head"]["sha"])
    return JSONResponse({"status": "accepted", "scan_id": scan_id}, status_code=202)


@app.get("/agents")
async def agents():
    s = get_settings()
    urls = {"scanner": s.scanner_a2a_url, "validator": s.validator_a2a_url, "report": s.report_a2a_url,
            "report-validator": s.report_validator_a2a_url, "pr-gate": s.prgate_a2a_url}
    out = {}
    for name, url in urls.items():
        if not url:
            out[name] = {"mode": "in-process (set the *_A2A_URL settings to run it as an A2A service)"}
            continue
        try:
            out[name] = await fetch_agent_card(url)
        except Exception as e:
            out[name] = {"error": str(e)}
    return out


@app.get("/graph", response_class=Response)
async def graph_diagram():
    return Response(service.graph.get_graph().draw_mermaid(), media_type="text/plain")


@app.get("/metrics", include_in_schema=False)
async def prometheus_metrics():
    """Prometheus scrape endpoint (text format)."""
    from common.metrics import exposition

    body, ctype = exposition()
    return Response(body, media_type=ctype)


@app.get("/api/metrics")
async def metrics():
    runs = get_memory().list_runs(500)
    done = [r for r in runs if r.get("finished") and r.get("started")]
    prs = [r for r in runs if r.get("mode") == "pr" and r.get("decision")]
    cands = sum(r.get("candidates", 0) for r in done)
    return {
        "scans": len(runs),
        "scans_by_status": {s: sum(1 for r in runs if r.get("status") == s) for s in {r.get("status") for r in runs}},
        "avg_duration_seconds": round(sum(r["finished"] - r["started"] for r in done) / len(done), 1) if done else 0,
        "pr_block_rate": round(sum(1 for r in prs if r["decision"] == "block") / len(prs), 2) if prs else 0,
        "validator_rejection_rate": round(sum(r.get("rejected", 0) for r in done) / cands, 2) if cands else 0,
        "avg_tokens_per_scan": round(sum(r.get("tokens", 0) for r in done) / len(done)) if done else 0,
        "findings_by_severity": {s: sum((r.get("counts") or {}).get(s, 0) for r in done) for s in ("critical", "major", "minor", "info")},
        "overrides": get_memory().list_overrides(20),
    }


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml")
