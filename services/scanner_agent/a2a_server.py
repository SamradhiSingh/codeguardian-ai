"""Scanner agent as an independent A2A service (Phase 9).  Run: python -m services.scanner_agent.a2a_server"""
import os

from common.a2a_util import build_agent_app
from services.scanner_agent.agent import scan_files

PORT = int(os.getenv("PORT", "8201"))
app = build_agent_app(
    name="scanner-agent",
    description="Finds vulnerabilities, bugs, errors and code smells by combining static-analysis tools (via MCP) with LLM reasoning and RAG.",
    skill_id="scan_files", skill_name="Scan files",
    skill_description="Scan a group of files (full repository or the files of a pull-request diff) and return candidate findings as JSON.",
    handler=scan_files, public_url=os.getenv("PUBLIC_URL", f"http://localhost:{PORT}/"), tags=["scan_files", "scan_diff", "sast"],
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
