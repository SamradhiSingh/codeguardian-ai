"""Report Validation agent as an A2A service.  Run: python -m services.report_validator_agent.a2a_server"""
import os

from common.a2a_util import build_agent_app
from services.report_validator_agent.agent import validate_report

PORT = int(os.getenv("PORT", "8204"))
app = build_agent_app(
    name="report-validator-agent",
    description="Independently checks a report: evidence, paths and lines exist, counts match, no duplicates, valid CWE/OWASP ids, "
                "no hallucinated references; LLM or Foundry-hosted agent judges explanations and fixes.",
    skill_id="validate_report", skill_name="Validate report",
    skill_description="Returns 'approved' or 'rejected' with the list of defects for the Report Generator.",
    handler=validate_report, public_url=os.getenv("PUBLIC_URL", f"http://localhost:{PORT}/"), tags=["validate_report"],
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
