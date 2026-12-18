"""Test settings: isolated data folder, no Azure, no real GitHub, no LLM (deterministic)."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_tmp = tempfile.mkdtemp(prefix="cg-tests-")
for key in ["AOAI_ENDPOINT", "AOAI_API_KEY", "CHAT_DEPLOYMENT", "EMBED_DEPLOYMENT", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT",
            "BLOB_ACCOUNT_URL", "BLOB_CONNECTION_STRING", "GITHUB_TOKEN", "GITHUB_APP_ID", "FOUNDRY_PROJECT_ENDPOINT", "API_KEY",
            "REPO_MCP_URL", "ANALYSIS_MCP_URL", "GITHUB_MCP_URL", "SCANNER_A2A_URL", "VALIDATOR_A2A_URL", "REPORT_A2A_URL",
            "REPORT_VALIDATOR_A2A_URL", "PRGATE_A2A_URL", "INTERNAL_TOKEN"]:
    os.environ[key] = ""
os.environ["DATA_DIR"] = _tmp
os.environ["WORK_DIR"] = str(Path(_tmp) / "work")
os.environ["WEBHOOK_SECRET"] = "test-secret"
