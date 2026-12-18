"""Report Generator agent as an A2A service.  Run: python -m services.report_agent.a2a_server"""
import os

from common.a2a_util import build_agent_app
from services.report_agent.agent import handle

PORT = int(os.getenv("PORT", "8203"))
app = build_agent_app(
    name="report-agent",
    description="Groups, deduplicates and explains validated findings and builds the HTML, PDF and JSON report.",
    skill_id="build_report", skill_name="Build report",
    skill_description="action=build_report: draft report from validated findings (repairs listed defects on retry). "
                      "action=render_report: render and store HTML/PDF/JSON.",
    handler=handle, public_url=os.getenv("PUBLIC_URL", f"http://localhost:{PORT}/"), tags=["build_report", "render_report"],
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
