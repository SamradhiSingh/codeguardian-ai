"""Agent-to-Agent (A2A) helpers built on the official A2A Python SDK (a2a-sdk).

Server side: every agent service publishes an *agent card* at /.well-known/agent-card.json
(name, description, skills, endpoint, auth) and accepts A2A tasks on its JSON-RPC endpoint.

Client side: the Orchestrator discovers the card, sends a task with a JSON data part and reads the
result artifact. The scan id travels inside every payload as the correlation id, so logs from all
services can be joined for one scan.

When an agent URL is not configured, call_agent() runs the agent function in-process instead
(local development and tests). Production / Docker always uses A2A.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Awaitable, Callable

from .config import get_settings
from .log import correlation_id, current_agent, current_repo, get_logger

log = get_logger("a2a")
Handler = Callable[[dict], Awaitable[dict]]


def build_agent_app(*, name: str, description: str, skill_id: str, skill_name: str, skill_description: str,
                    handler: Handler, public_url: str, tags: list[str] | None = None):
    """FastAPI app that serves one agent over A2A (agent card + JSON-RPC endpoint + /health)."""
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse
    from a2a.helpers import get_data_parts, new_data_part, new_task_from_user_message
    from a2a.server.agent_execution import AgentExecutor, RequestContext
    from a2a.server.events import EventQueue
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.server.routes import add_a2a_routes_to_fastapi, create_agent_card_routes, create_jsonrpc_routes
    from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
    from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill, HTTPAuthSecurityScheme, SecurityScheme

    class _Executor(AgentExecutor):
        async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
            task = context.current_task or new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
            updater = TaskUpdater(event_queue, task.id, task.context_id)
            await updater.start_work()
            data = get_data_parts(context.message.parts)
            payload = data[0] if data else {}
            if isinstance(payload, dict) and "json" in payload:  # exact types (ints stay ints)
                payload = json.loads(payload["json"])
            correlation_id.set(str(payload.get("scan_id", "-")))
            current_agent.set(name.removesuffix("-agent").replace("-", "_"))  # scanner-agent -> scanner
            if payload.get("repo"):
                current_repo.set(str(payload["repo"]))
            log.info("%s: A2A task %s received", name, task.id)
            try:
                result = await handler(payload)
                await updater.add_artifact([new_data_part({"json": json.dumps(result, default=str)})], name="result")
                await updater.complete()
            except Exception as e:  # reported to the caller as a failed task
                log.exception("%s failed", name)
                await updater.add_artifact([new_data_part({"error": str(e)})], name="error")
                await updater.failed()

        async def cancel(self, context, event_queue) -> None:  # pragma: no cover
            pass

    s = get_settings()
    security = {}
    if s.internal_token:
        security = {"bearer": SecurityScheme(http_auth_security_scheme=HTTPAuthSecurityScheme(scheme="bearer"))}
    card = AgentCard(
        name=name, description=description, version="1.0.0",
        supported_interfaces=[AgentInterface(url=public_url, protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["application/json"], default_output_modes=["application/json"],
        skills=[AgentSkill(id=skill_id, name=skill_name, description=skill_description, tags=tags or ["code-review"])],
        security_schemes=security,
    )
    request_handler = DefaultRequestHandler(agent_executor=_Executor(), task_store=InMemoryTaskStore(), agent_card=card)
    app = FastAPI(title=name)

    @app.middleware("http")
    async def _auth(request: Request, call_next):
        # only the Orchestrator (holder of INTERNAL_TOKEN) may send tasks; the card and /health stay readable
        if s.internal_token and request.method == "POST":
            if request.headers.get("authorization", "") != f"Bearer {s.internal_token}":
                return JSONResponse({"error": "unauthorised"}, status_code=401)
        return await call_next(request)

    @app.get("/health")
    async def health():
        return {"status": "ok", "agent": name}

    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics():
        from fastapi.responses import Response
        from common.metrics import exposition

        body, ctype = exposition()
        return Response(body, media_type=ctype)

    add_a2a_routes_to_fastapi(app, agent_card_routes=create_agent_card_routes(card),
                              jsonrpc_routes=create_jsonrpc_routes(request_handler, rpc_url="/"))
    return app


async def _send_a2a(url: str, payload: dict, timeout: int) -> dict:
    import httpx
    from a2a.client import ClientConfig, create_client
    from a2a.helpers import get_data_parts, new_data_part
    from a2a.types import Message, Role, SendMessageRequest
    import uuid

    s = get_settings()
    headers = {"Authorization": f"Bearer {s.internal_token}"} if s.internal_token else {}
    async with httpx.AsyncClient(timeout=timeout, headers=headers) as hc:
        client = await create_client(url, client_config=ClientConfig(streaming=False, httpx_client=hc))
        msg = Message(role=Role.ROLE_USER, message_id=str(uuid.uuid4()),
                      parts=[new_data_part({"json": json.dumps(payload, default=str)})])
        async for event in client.send_message(SendMessageRequest(message=msg)):
            task = event.task
            for art in task.artifacts:
                for part in get_data_parts(art.parts):
                    if "error" in part:
                        raise RuntimeError(f"agent at {url} failed: {part['error']}")
                    if "json" in part:
                        return json.loads(part["json"])
            raise RuntimeError(f"agent at {url} returned no result (state {task.status.state})")
    raise RuntimeError(f"no response from agent at {url}")


async def call_agent(url: str, local: Handler, payload: dict, *, agent: str) -> dict:
    """Send a task to an agent over A2A (retry once, then fail) - or run it in-process when url is empty."""
    from common.metrics import agent_retry, timed_agent_call

    payload = {**payload, "scan_id": payload.get("scan_id") or correlation_id.get()}
    with timed_agent_call(agent, action=str(payload.get("action") or "run")):
        if not url:
            return await local(payload)
        timeout = get_settings().agent_timeout_seconds
        last: Exception | None = None
        for attempt in (1, 2):
            try:
                log.info("A2A -> %s (%s), attempt %d", agent, url, attempt)
                return await asyncio.wait_for(_send_a2a(url, payload, timeout), timeout + 5)
            except Exception as e:  # timeout, connection refused, agent error
                last = e
                log.warning("A2A call to %s failed (attempt %d): %s", agent, attempt, e)
                if attempt == 1:
                    agent_retry(agent)
                await asyncio.sleep(2)
        raise RuntimeError(f"{agent} agent unavailable after retry: {last}")


async def fetch_agent_card(url: str) -> dict:
    import httpx

    async with httpx.AsyncClient(timeout=10) as hc:
        r = await hc.get(url.rstrip("/") + "/.well-known/agent-card.json")
        r.raise_for_status()
        return r.json()
