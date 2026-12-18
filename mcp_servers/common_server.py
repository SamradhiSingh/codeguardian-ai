"""Shared runner for the MCP servers: streamable-HTTP transport, bearer-token check and /health."""
from __future__ import annotations

import os


class _NoServer:
    """Stand-in when the MCP server library is unavailable (e.g. the separate MAF environment):
    the tool functions still work when imported and called directly."""

    def __init__(self, name: str):
        self.name = name

    def tool(self, *args, **kwargs):
        return lambda fn: fn


def make_server(name: str):
    try:
        from mcp.server.fastmcp import FastMCP

        return FastMCP(name, stateless_http=True, json_response=True)
    except Exception:  # pragma: no cover
        return _NoServer(name)


def run(mcp, default_port: int) -> None:
    import contextlib

    import uvicorn
    from starlette.applications import Starlette
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse
    from starlette.routing import Mount, Route

    token = os.getenv("INTERNAL_TOKEN", "")

    class Auth(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            if token and request.url.path.startswith("/mcp") and request.headers.get("authorization") != f"Bearer {token}":
                return JSONResponse({"error": "unauthorised"}, status_code=401)
            return await call_next(request)

    async def health(_):
        return JSONResponse({"status": "ok", "server": mcp.name})

    async def prometheus_metrics(_):
        from starlette.responses import Response
        from common.metrics import exposition

        body, ctype = exposition()
        return Response(body, media_type=ctype)

    @contextlib.asynccontextmanager
    async def lifespan(_app):
        async with mcp.session_manager.run():
            yield

    app = Starlette(routes=[Route("/health", health), Route("/metrics", prometheus_metrics), Mount("/", app=mcp.streamable_http_app())], lifespan=lifespan)
    app.add_middleware(Auth)
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", default_port)))
