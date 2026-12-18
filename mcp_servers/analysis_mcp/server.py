"""analysis-mcp: static-analysis tools exposed over MCP (Phase 3).

Runs Semgrep, Bandit, Ruff, pip-audit and Gitleaks when they are installed (they all are in the
Docker image), plus built-in rules that always work. Every result is normalised into the Finding
schema WITHOUT any LLM involvement.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mcp_servers.common_server import make_server  # noqa: E402

from mcp_servers.analysis_mcp.normalisers import builtin, tools  # noqa: E402
from mcp_servers.repo_mcp import server as repo  # noqa: E402

mcp = make_server("analysis-mcp")


def _workspace(repo_id: str, source_repo: str = "", ref: str = "", sha: str = "") -> Path:
    """Folder of a prepared repo. If this service does not share the repo-mcp volume (e.g. separate
    containers on Azure), it fetches its own read-only copy using the same deterministic repo id."""
    base = repo._safe(repo_id)
    if not base.exists() and source_repo:
        repo.prepare_repo(source_repo, ref or "main", sha)
    if not base.exists():
        raise ValueError(f"Repository {repo_id} is not prepared")
    return base


def _files(base: Path, files: list[str] | None) -> list[str]:
    if files:
        return [f for f in files if (base / f).is_file() and base in (base / f).resolve().parents]
    return repo.list_files(base.name)


def run_builtin_rules(repo_id: str, files: list[str] | None = None, source_repo: str = "", ref: str = "", sha: str = "") -> list[dict]:
    """Built-in AST rules for Python, a secrets detector and offline dependency advisories."""
    base = _workspace(repo_id, source_repo, ref, sha)
    out = []
    for rel in _files(base, files):
        text = (base / rel).read_text(errors="ignore")
        if rel.endswith(".py"):
            out += builtin.scan_python(rel, text)
        if Path(rel).name.startswith("requirements") and rel.endswith(".txt"):
            out += builtin.scan_requirements(rel, text)
        out += builtin.scan_secrets(rel, text)
    return out


def _wrap(runner):
    def tool_fn(repo_id: str, files: list[str] | None = None, source_repo: str = "", ref: str = "", sha: str = "") -> dict:
        base = _workspace(repo_id, source_repo, ref, sha)
        findings, status = runner(base, _files(base, files))
        return {"findings": findings, "status": status}
    tool_fn.__doc__ = f"Run {runner.__name__.removeprefix('run_')} and return normalised findings plus the tool status."
    return tool_fn


run_bandit = _wrap(tools.run_bandit)
run_semgrep = _wrap(tools.run_semgrep)
run_ruff = _wrap(tools.run_ruff)
run_dependency_audit = _wrap(tools.run_pip_audit)
run_gitleaks = _wrap(tools.run_gitleaks)


def run_all_analysers(repo_id: str, files: list[str] | None = None, source_repo: str = "", ref: str = "", sha: str = "") -> dict:
    """Run every analyser on the given files (or the whole repo). Returns findings and a status per tool."""
    base = _workspace(repo_id, source_repo, ref, sha)
    targets = _files(base, files)
    findings, status = [], {}
    for name, runner in [("semgrep", tools.run_semgrep), ("bandit", tools.run_bandit), ("ruff", tools.run_ruff),
                         ("pip-audit", tools.run_pip_audit), ("gitleaks", tools.run_gitleaks)]:
        try:
            res, st = runner(base, targets)
        except Exception as e:  # one broken tool must not stop the scan
            res, st = [], f"error: {e}"
        findings += res
        status[name] = st
    findings += run_builtin_rules(repo_id, targets)
    status["builtin-rules"] = "ok"
    return {"findings": findings, "status": status}


TOOL_NAMES = ["run_all_analysers", "run_builtin_rules", "run_bandit", "run_semgrep", "run_ruff", "run_dependency_audit", "run_gitleaks"]
for _name in TOOL_NAMES:
    mcp.tool(name=_name)(globals()[_name])

if __name__ == "__main__":
    from mcp_servers.common_server import run

    run(mcp, 8102)
