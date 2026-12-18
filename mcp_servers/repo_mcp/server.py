"""repo-mcp: read-only access to a cloned repository inside a sandboxed working directory (Phase 3).

Tools: prepare_repo, list_files, read_file, get_lines, search_code, file_info, cleanup_repo.
Every path is checked so nothing outside the workspace can be read (path traversal is rejected).
Scanned code is NEVER executed.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mcp_servers.common_server import make_server  # noqa: E402

from common.config import ROOT, get_settings  # noqa: E402

mcp = make_server("repo-mcp")

DEMO_REPO = ROOT / "evaluation" / "seeded_repo"
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx"}
EXTRA_FILES = {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.cfg", "package.json", "Pipfile", ".env"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".tox", "site-packages"}
MAX_FILE_BYTES = 400_000


def _root() -> Path:
    return get_settings().work_dir.resolve()


def _safe(repo_id: str, path: str = "") -> Path:
    """Resolve a path inside the workspace; reject anything that escapes it (path traversal)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", repo_id or ""):
        raise ValueError("Invalid repo id")
    base = (_root() / repo_id).resolve()
    p = (base / path).resolve()
    if p != base and base not in p.parents:
        raise ValueError("Path outside workspace")
    return p


def _git(args: list[str], cwd: Path | None = None, timeout: int = 180) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(a for a in args if 'extraheader' not in a)} failed: {out.stderr.strip()[:300]}")
    return out.stdout.strip()


def _clone_url(repo: str) -> str:
    if re.fullmatch(r"[\w.-]+/[\w.-]+", repo):  # owner/name on GitHub
        return f"https://github.com/{repo}.git"
    if repo.startswith(("https://", "git@")):
        return repo
    raise ValueError("repo must be 'demo', 'owner/name' or an https Git URL")


def prepare_repo(repo: str, ref: str = "main", sha: str = "") -> dict:
    """Clone a repository (or copy the seeded demo repository) into a fresh sandboxed folder.
    Returns the repo_id to use with the other tools and the commit that was checked out."""
    key = hashlib.sha1(f"{repo}@{ref}@{sha}".encode()).hexdigest()[:10]
    repo_id = re.sub(r"[^A-Za-z0-9_.-]", "_", repo.split("/")[-1].removesuffix(".git"))[:40] + "-" + key
    target = _safe(repo_id)
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    if repo == "demo":
        shutil.copytree(DEMO_REPO, target)
        return {"repo_id": repo_id, "commit": "seeded-demo", "source": "seeded demo repository"}
    url = _clone_url(repo)
    token = get_settings().github_token
    auth = ["-c", f"http.extraheader=Authorization: Basic {_basic(token)}"] if token and "github.com" in url else []
    if sha:
        target.mkdir(parents=True)
        _git(["init", "-q"], cwd=target)
        _git([*auth, "fetch", "-q", "--depth", "1", url, sha], cwd=target)
        _git(["checkout", "-q", "FETCH_HEAD"], cwd=target)
    else:
        _git([*auth, "clone", "-q", "--depth", "1", "--branch", ref, url, str(target)])
    commit = _git(["rev-parse", "HEAD"], cwd=target)
    shutil.rmtree(target / ".git", ignore_errors=True)  # no history needed, smaller sandbox
    return {"repo_id": repo_id, "commit": commit, "source": url}


def _basic(token: str) -> str:
    import base64

    return base64.b64encode(f"x-access-token:{token}".encode()).decode()


def list_files(repo_id: str, pattern: str = "**/*") -> list[str]:
    """List source files (Python/JavaScript plus dependency manifests) in a prepared repo matching a glob pattern."""
    base = _safe(repo_id)
    out = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = p.relative_to(base).as_posix()
            if (p.suffix in CODE_EXT or name in EXTRA_FILES) and fnmatch.fnmatch(rel, pattern.replace("**/", "*")) \
                    and p.stat().st_size <= MAX_FILE_BYTES:
                out.append(rel)
    return out[: get_settings().max_files]


def read_file(repo_id: str, path: str, start: int = 1, end: int = 200) -> str:
    """Read a line range from a file, each line prefixed with its line number."""
    lines = _safe(repo_id, path).read_text(errors="ignore").splitlines()
    start, end = max(1, int(start)), min(len(lines), int(end))
    return "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1:end], start))


def get_lines(repo_id: str, path: str, start: int, end: int) -> list[str]:
    """Raw text of lines start..end (1-based, inclusive). Used to verify evidence snippets."""
    p = _safe(repo_id, path)
    if not p.is_file():
        return []
    lines = p.read_text(errors="ignore").splitlines()
    return lines[max(0, int(start) - 1):int(end)]


def file_info(repo_id: str, path: str) -> dict:
    """Whether a file exists in the repo and how many lines it has."""
    try:
        p = _safe(repo_id, path)
    except ValueError:
        return {"exists": False, "line_count": 0}
    if not p.is_file():
        return {"exists": False, "line_count": 0}
    return {"exists": True, "line_count": len(p.read_text(errors="ignore").splitlines())}


def search_code(repo_id: str, regex: str, pattern: str = "**/*", max_results: int = 50) -> list[dict]:
    """Search the repo with a regular expression; returns file, line number and line text."""
    rx = re.compile(regex)
    hits = []
    for rel in list_files(repo_id, pattern):
        for i, line in enumerate(_safe(repo_id, rel).read_text(errors="ignore").splitlines(), 1):
            if rx.search(line):
                hits.append({"file": rel, "line": i, "text": line.strip()[:200]})
                if len(hits) >= max_results:
                    return hits
    return hits


def cleanup_repo(repo_id: str) -> bool:
    """Delete the sandboxed copy of a repository."""
    shutil.rmtree(_safe(repo_id), ignore_errors=True)
    return True


TOOL_NAMES = ["prepare_repo", "list_files", "read_file", "get_lines", "file_info", "search_code", "cleanup_repo"]
for _name in TOOL_NAMES:
    mcp.tool()(globals()[_name])

if __name__ == "__main__":
    from mcp_servers.common_server import run

    run(mcp, 8101)
