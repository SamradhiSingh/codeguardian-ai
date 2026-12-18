"""PR Gate agent as an A2A service.  Run: python -m services.pr_gate_agent.a2a_server"""
import os

from common.a2a_util import build_agent_app
from services.pr_gate_agent.agent import handle

PORT = int(os.getenv("PORT", "8205"))
app = build_agent_app(
    name="pr-gate-agent",
    description="Applies the deterministic PR gate policy (block / approve with warnings / approve / fail closed) and publishes "
                "the check result, annotations and review to GitHub through github-mcp.",
    skill_id="decide_pr", skill_name="Decide PR",
    skill_description="action=decide_pr: gate decision from validated findings. action=publish_result: post check, annotations and review.",
    handler=handle, public_url=os.getenv("PUBLIC_URL", f"http://localhost:{PORT}/"), tags=["decide_pr", "publish_result"],
)

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=PORT)
