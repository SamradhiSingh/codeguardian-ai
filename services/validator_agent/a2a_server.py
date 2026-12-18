"""Code Validation agent as an A2A service.  Run: python -m services.validator_agent.a2a_server"""
import os

from common.a2a_util import build_agent_app
from services.validator_agent.agent import validate_findings

PORT = int(os.getenv("PORT", "8202"))
app = build_agent_app(
    name="validator-agent",
    description="Confirms or rejects candidate findings by re-reading the code, checking evidence and memory, and assigning final severity and confidence.",
    skill_id="validate_findings", skill_name="Validate findings",
    skill_description="Takes candidate findings and returns validated, rejected and suppressed findings with confidence scores.",
    handler=validate_findings, public_url=os.getenv("PUBLIC_URL", f"http://localhost:{PORT}/"), tags=["validate_findings"],
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
