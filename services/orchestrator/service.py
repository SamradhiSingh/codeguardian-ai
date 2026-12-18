"""Runs workflows in the background, with a persistent LangGraph checkpointer (one thread per scan or PR)."""
from __future__ import annotations

import asyncio
import time
import uuid

from langgraph.types import Command

from common.config import get_settings
from common.log import correlation_id, get_logger
from common import metrics
from common.memory import get_memory
from common.models import ScanRequest
from services.orchestrator.graph import build_graph

log = get_logger("service")


class ScanService:
    def __init__(self):
        self._decision_counted: set[str] = set()
        self.graph = None
        self._conn = None
        self.tasks: dict[str, asyncio.Task] = {}

    async def start(self) -> None:
        import aiosqlite
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        self._conn = await aiosqlite.connect(str(get_settings().data_dir / "checkpoints.db"))
        saver = AsyncSqliteSaver(self._conn)
        await saver.setup()
        self.graph = build_graph(saver)
        # runs that were in progress when the service stopped cannot continue safely: fail them closed
        for run in get_memory().list_runs(200):
            if run.get("status") in ("queued", "preparing", "scanning", "validating", "reporting") or str(run.get("status", "")).startswith("rebuilding"):
                get_memory().update_run(run["id"], status="failed", error="service restarted during the scan; please re-run")

    async def stop(self) -> None:
        for t in self.tasks.values():
            t.cancel()
        if self._conn:
            await self._conn.close()

    def _config(self, scan_id: str) -> dict:
        return {"configurable": {"thread_id": scan_id}, "recursion_limit": 60}

    async def start_scan(self, req: ScanRequest, installation_id: str = "", options: dict | None = None, sha: str = "") -> str:
        scan_id = f"{req.mode.value}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
        get_memory().save_run({"id": scan_id, "repo": req.repo, "ref": req.ref, "mode": req.mode.value,
                               "pr_number": req.pr_number, "status": "queued", "started": time.time()})
        state = {"scan_id": scan_id, "repo": req.repo, "ref": req.ref, "mode": req.mode.value, "pr_number": req.pr_number,
                 "installation_id": installation_id, "options": options or {}, "sha": sha,
                 "deadline": time.time() + get_settings().scan_timeout_seconds}
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, state))
        return scan_id

    async def _run(self, scan_id: str, payload) -> None:
        correlation_id.set(scan_id)
        metrics.scans_running(1)
        try:
            await asyncio.wait_for(self.graph.ainvoke(payload, self._config(scan_id)),
                                   timeout=get_settings().scan_timeout_seconds + 120)
        except Exception as e:  # time budget or crash: fail closed
            log.exception("workflow crashed")
            get_memory().update_run(scan_id, status="failed", error=f"workflow error: {e}", finished=time.time())
        finally:
            self.tasks.pop(scan_id, None)
            metrics.scans_running(-1)
            run = get_memory().get_run(scan_id) or {}
            # a blocked PR pauses for human review: its decision is counted now, the scan itself when it ends
            paused = run.get("status") == "awaiting human review"
            first = scan_id not in self._decision_counted
            if run.get("decision") and run.get("mode") == "pr":
                self._decision_counted.add(scan_id)
            metrics.record_scan(run, count_scan=not paused, count_decision=first, observe_time=first)

    async def resume(self, scan_id: str, decision: dict) -> None:
        """Resume a run paused at human_review with the reviewer's decision."""
        self.tasks[scan_id] = asyncio.create_task(self._run(scan_id, Command(resume=decision)))

    async def state(self, scan_id: str) -> dict:
        snap = await self.graph.aget_state(self._config(scan_id))
        values = dict(snap.values or {})
        return {
            "next": list(snap.next or []),
            "interrupted": bool(snap.tasks and any(t.interrupts for t in snap.tasks)),
            "candidates": len(values.get("candidate_findings", [])),
            "validated": len(values.get("validated_findings", [])),
            "rejected": [{"title": r["finding"].get("title"), "file": r["finding"].get("file_path"),
                          "line": r["finding"].get("start_line"), "reason": r["reason"]} for r in values.get("rejected", [])],
            "report_validation": values.get("report_validation"),
            "decision": values.get("decision"),
            "errors": values.get("errors", []),
            "retry_count": values.get("retry_count", 0),
            "files": values.get("file_inventory", []),
            "tool_status": values.get("tool_status", {}),
        }

    async def findings(self, scan_id: str) -> list[dict]:
        snap = await self.graph.aget_state(self._config(scan_id))
        return (snap.values or {}).get("report_draft", {}).get("findings", [])
