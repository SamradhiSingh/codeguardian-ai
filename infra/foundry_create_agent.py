"""Phase 11A: create the Report Validation Agent on Foundry Agent Service (agent as a service).

    pip install azure-ai-projects azure-identity
    az login
    set FOUNDRY_PROJECT_ENDPOINT=https://<resource>.services.ai.azure.com/api/projects/<project>
    set CHAT_DEPLOYMENT=gpt-6-luna
    python infra/foundry_create_agent.py            # creates / updates the agent 'report-validator'
    python infra/foundry_create_agent.py --test     # also sends a good and a corrupted finding to it

Optional: REPO_MCP_PUBLIC_URL=https://.../mcp attaches repo-mcp as an MCP tool, so the hosted agent can confirm
paths and lines itself (repo-mcp must then be reachable from Foundry, e.g. external ingress + INTERNAL_TOKEN).
After creating it, set FOUNDRY_PROJECT_ENDPOINT and FOUNDRY_AGENT_NAME=report-validator for the report-validator
service: it then sends its judgement checks to this hosted agent (mechanical checks always run in code).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from azure.ai.projects import AIProjectClient  # noqa: E402
from azure.ai.projects.models import MCPTool, PromptAgentDefinition  # noqa: E402
from azure.identity import DefaultAzureCredential  # noqa: E402

from services.report_validator_agent.agent import INSTRUCTIONS  # noqa: E402

NAME = os.getenv("FOUNDRY_AGENT_NAME", "report-validator")


def main() -> None:
    endpoint = os.environ["FOUNDRY_PROJECT_ENDPOINT"]
    model = os.environ.get("CHAT_DEPLOYMENT", "gpt-6-luna")
    project = AIProjectClient(endpoint=endpoint, credential=DefaultAzureCredential())
    tools = []
    if os.getenv("REPO_MCP_PUBLIC_URL"):
        headers = {"Authorization": f"Bearer {os.environ['INTERNAL_TOKEN']}"} if os.getenv("INTERNAL_TOKEN") else None
        tools.append(MCPTool(server_label="repo_mcp", server_url=os.environ["REPO_MCP_PUBLIC_URL"],
                             allowed_tools=["file_info", "get_lines", "read_file"], require_approval="never", headers=headers))
    agent = project.agents.create_version(
        agent_name=NAME,
        description="CodeGuardian AI Report Validation Agent: checks explanations and fixes against the code.",
        definition=PromptAgentDefinition(model=model, instructions=INSTRUCTIONS, tools=tools or None),
    )
    print(f"Agent '{agent.name}' version {agent.version} ready in {endpoint}")

    if "--test" in sys.argv:
        client = project.get_openai_client()
        for label, item in [
            ("good", {"finding_id": "CG-0001", "title": "SQL injection", "severity": "critical",
                      "code": "query = f\"SELECT * FROM users WHERE name = '{name}'\"\ncursor.execute(query)",
                      "explanation": "User input is placed directly in the SQL query.", "suggested_fix": "Use cursor.execute(sql, (name,))."}),
            ("corrupted", {"finding_id": "CG-0002", "title": "SQL injection", "severity": "critical",
                           "code": "return secrets.token_urlsafe(32)",
                           "explanation": "The SQL query concatenates the user name.", "suggested_fix": "Use an ORM."}),
        ]:
            resp = client.responses.create(input=json.dumps({"findings": [item]}),
                                           extra_body={"agent_reference": {"name": NAME, "type": "agent_reference"}})
            print(f"[{label}] {resp.output_text}")


if __name__ == "__main__":
    main()
