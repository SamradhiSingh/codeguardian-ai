"""How agents reach their tools: through MCP (Model Context Protocol).

* If REPO_MCP_URL / ANALYSIS_MCP_URL / GITHUB_MCP_URL are set, tools are called over the network
  using the MCP streamable-HTTP transport (this is how the Docker / Azure deployment works).
* If they are empty, the same tool functions are imported and called in-process
  (fast local development and unit tests). The tool code is identical either way.
"""
from __future__ import annotations
import inspect  
import asyncio
import importlib
import json
from typing import Any

from .config import get_settings
from .log import get_logger

log = get_logger("mcp")

SERVERS = {
    "repo": ("repo_mcp_url", "mcp_servers.repo_mcp.server"),
    "analysis": ("analysis_mcp_url", "mcp_servers.analysis_mcp.server"),
    "github": ("github_mcp_url", "mcp_servers.github_mcp.server"),
}


def _url(server: str) -> str:
    attr, _ = SERVERS[server]
    url = getattr(get_settings(), attr)
    if url and not url.rstrip("/").endswith("/mcp"):
        url = url.rstrip("/") + "/mcp"
    return url


def _parse(result) -> Any:
    if getattr(result, "isError", False):
        text = " ".join(getattr(c, "text", "") for c in result.content)
        raise RuntimeError(f"MCP tool error: {text}")
    sc = getattr(result, "structuredContent", None)
    if sc is not None:
        # FastMCP wraps non-object return values as {"result": ...}
        return sc["result"] if isinstance(sc, dict) and set(sc) == {"result"} else sc
    texts = [getattr(c, "text", "") for c in result.content]
    if len(texts) == 1:
        try:
            return json.loads(texts[0])
        except (json.JSONDecodeError, TypeError):
            return texts[0]
    return [json.loads(t) if t.strip().startswith(("{", "[")) else t for t in texts]


async def call_tool(server: str, tool: str, args: dict | None = None) -> Any:
    from common.metrics import timed_tool_call

    with timed_tool_call(server, tool, repo=str((args or {}).get("repo") or "")):
        return await _call_tool(server, tool, args)


async def _call_tool(server: str, tool: str, args: dict | None = None) -> Any:
    args = args or {}
    url = _url(server)
    if not url:  # in-process
        module = importlib.import_module(SERVERS[server][1])
        fn = getattr(module, tool)
        if inspect.iscoroutinefunction(fn):
            return await fn(**args)
        return await asyncio.to_thread(fn, **args)
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    headers = {"Authorization": f"Bearer {get_settings().internal_token}"} if get_settings().internal_token else None
    async with streamablehttp_client(url, headers=headers, timeout=60, sse_read_timeout=600) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args)
    return _parse(result)  # parsed outside the session so tool errors surface as a clear RuntimeError


async def langchain_tools(server: str, names: list[str] | None = None) -> list:
    """The server's MCP tools as LangChain tools (Phase 5: 'load MCP tools into LangChain')."""
    url = _url(server)
    if url:
        from langchain_mcp_adapters.client import MultiServerMCPClient

        conn = {"url": url, "transport": "streamable_http"}
        if get_settings().internal_token:
            conn["headers"] = {"Authorization": f"Bearer {get_settings().internal_token}"}
        tools = await MultiServerMCPClient({server: conn}).get_tools()
    else:
        from langchain_core.tools import StructuredTool

        module = importlib.import_module(SERVERS[server][1])
        tools = [StructuredTool.from_function(func=getattr(module, n), name=n,
                                              description=(getattr(module, n).__doc__ or n).strip())
                 for n in getattr(module, "TOOL_NAMES", [])]
    return [t for t in tools if not names or t.name in names]
