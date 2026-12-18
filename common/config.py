"""Configuration loader (Appendix B). Every value comes from environment variables or a local .env file.

Local-first design: when an Azure setting is empty, a free local stand-in is used instead
(SQLite for Cosmos DB, a folder for Blob Storage, a local search index for Azure AI Search),
so the whole system runs on a laptop. Fill the Azure values in .env to switch to Azure.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

try:  # optional: read .env when present
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except ImportError:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parent.parent


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool = False) -> bool:
    return _env(name, str(default)).lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    # --- Azure OpenAI ---
    aoai_endpoint: str = field(default_factory=lambda: _env("AOAI_ENDPOINT"))
    aoai_api_key: str = field(default_factory=lambda: _env("AOAI_API_KEY"))
    aoai_api_version: str = field(default_factory=lambda: _env("AOAI_API_VERSION", "2025-04-01-preview"))
    chat_deployment: str = field(default_factory=lambda: _env("CHAT_DEPLOYMENT"))
    embed_deployment: str = field(default_factory=lambda: _env("EMBED_DEPLOYMENT"))
    llm_temperature: str = field(default_factory=lambda: _env("LLM_TEMPERATURE"))  # empty = model default
    use_managed_identity: bool = field(default_factory=lambda: _bool("USE_MANAGED_IDENTITY"))
    # --- Azure AI Search (RAG) ---
    search_endpoint: str = field(default_factory=lambda: _env("SEARCH_ENDPOINT"))
    search_api_key: str = field(default_factory=lambda: _env("SEARCH_API_KEY"))
    search_index: str = field(default_factory=lambda: _env("SEARCH_INDEX", "codeguardian-knowledge"))
    memory_index: str = field(default_factory=lambda: _env("MEMORY_INDEX", "codeguardian-memory"))
    # --- Cosmos DB (memory) ---
    cosmos_endpoint: str = field(default_factory=lambda: _env("COSMOS_ENDPOINT"))
    cosmos_key: str = field(default_factory=lambda: _env("COSMOS_KEY"))
    cosmos_db: str = field(default_factory=lambda: _env("COSMOS_DB", "codeguardian"))
    # --- Blob Storage (reports) ---
    blob_account_url: str = field(default_factory=lambda: _env("BLOB_ACCOUNT_URL"))
    blob_connection_string: str = field(default_factory=lambda: _env("BLOB_CONNECTION_STRING"))
    report_container: str = field(default_factory=lambda: _env("REPORT_CONTAINER", "reports"))
    # --- GitHub ---
    webhook_secret: str = field(default_factory=lambda: _env("WEBHOOK_SECRET"))
    github_token: str = field(default_factory=lambda: _env("GITHUB_TOKEN"))
    github_app_id: str = field(default_factory=lambda: _env("GITHUB_APP_ID"))
    github_private_key: str = field(default_factory=lambda: _env("GITHUB_PRIVATE_KEY").replace("\\n", "\n"))
    github_installation_id: str = field(default_factory=lambda: _env("GITHUB_INSTALLATION_ID"))
    public_base_url: str = field(default_factory=lambda: _env("PUBLIC_BASE_URL", "http://localhost:8000"))
    # --- Slack (incoming webhook) ---
    slack_webhook_url: str = field(default_factory=lambda: _env("SLACK_WEBHOOK_URL"))
    slack_notify: str = field(default_factory=lambda: _env("SLACK_NOTIFY", "scan_failed,pr_blocked,critical_findings"))
    # --- service endpoints (empty = call in-process, handy for development and tests) ---
    repo_mcp_url: str = field(default_factory=lambda: _env("REPO_MCP_URL"))
    analysis_mcp_url: str = field(default_factory=lambda: _env("ANALYSIS_MCP_URL"))
    github_mcp_url: str = field(default_factory=lambda: _env("GITHUB_MCP_URL"))
    scanner_a2a_url: str = field(default_factory=lambda: _env("SCANNER_A2A_URL"))
    validator_a2a_url: str = field(default_factory=lambda: _env("VALIDATOR_A2A_URL"))
    report_a2a_url: str = field(default_factory=lambda: _env("REPORT_A2A_URL"))
    report_validator_a2a_url: str = field(default_factory=lambda: _env("REPORT_VALIDATOR_A2A_URL"))
    prgate_a2a_url: str = field(default_factory=lambda: _env("PRGATE_A2A_URL"))
    internal_token: str = field(default_factory=lambda: _env("INTERNAL_TOKEN"))  # shared token for A2A calls
    # --- Foundry Agent Service (Report Validation Agent as a service) ---
    foundry_project_endpoint: str = field(default_factory=lambda: _env("FOUNDRY_PROJECT_ENDPOINT"))
    foundry_agent_name: str = field(default_factory=lambda: _env("FOUNDRY_AGENT_NAME", _env("FOUNDRY_AGENT_ID")))
    # --- limits (safety and cost) ---
    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 300))
    max_llm_files: int = field(default_factory=lambda: _int("MAX_LLM_FILES", 12))
    max_tokens_per_file: int = field(default_factory=lambda: _int("MAX_TOKENS_PER_FILE", 6000))
    max_llm_calls: int = field(default_factory=lambda: _int("MAX_LLM_CALLS", 60))
    scan_timeout_seconds: int = field(default_factory=lambda: _int("SCAN_TIMEOUT_SECONDS", 600))
    files_per_group: int = field(default_factory=lambda: _int("FILES_PER_GROUP", 8))
    agent_timeout_seconds: int = field(default_factory=lambda: _int("AGENT_TIMEOUT_SECONDS", 300))
    # --- experiment switches (section 8.3) ---
    prompt_version: str = field(default_factory=lambda: _env("PROMPT_VERSION", "v1"))  # v1 or v2 scanner prompt
    rag_enabled: bool = field(default_factory=lambda: _env("RAG_ENABLED", "true").lower() not in ("0", "false", "no"))
    rag_top_k: int = field(default_factory=lambda: _int("RAG_TOP_K", 5))  # guidance passages given to the LLM
    # --- local storage ---
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA_DIR", str(ROOT / "data"))))
    work_dir: Path = field(default_factory=lambda: Path(_env("WORK_DIR", str(ROOT / "data" / "work"))))

    @property
    def llm_enabled(self) -> bool:
        return bool(self.aoai_endpoint and self.chat_deployment and (self.aoai_api_key or self.use_managed_identity))

    @property
    def embeddings_enabled(self) -> bool:
        return bool(self.aoai_endpoint and self.embed_deployment and (self.aoai_api_key or self.use_managed_identity))


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    s.work_dir.mkdir(parents=True, exist_ok=True)
    return s
