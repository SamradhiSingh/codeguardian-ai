"""github-mcp: GitHub pull-request tools over MCP (Phase 3 and Phase 10).

Read tools: get_pull_request, list_pr_files, get_pr_diff.
Write tools: create_check_run, update_check_run, set_commit_status, submit_review, post_comment, report_status.

Authentication (least privilege, kept in Key Vault on Azure):
  * GitHub App (recommended): GITHUB_APP_ID + GITHUB_PRIVATE_KEY (+ GITHUB_INSTALLATION_ID or taken from the webhook).
    Only GitHub Apps can create check runs with line annotations.
  * Personal access token: GITHUB_TOKEN. Check runs are replaced by a commit status named "CodeGuardian AI",
    which branch protection can require in the same way.
  * Nothing configured: DRY-RUN mode - write actions are recorded in data/github_outbox.jsonl (local demo).
"""
from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import httpx  # noqa: E402
from mcp_servers.common_server import make_server  # noqa: E402

from common.config import get_settings  # noqa: E402
from common.log import event, get_logger  # noqa: E402

mcp = make_server("github-mcp")
API = "https://api.github.com"
CHECK_NAME = "CodeGuardian AI"
_token_cache: dict[str, tuple[str, float]] = {}
log = get_logger("github_api")


def _api_error(method: str, path: str, status: int, detail: str) -> None:
    """One log line per failed GitHub API call (Kibana: GitHub API errors)."""
    event(log, "github_api_error", logging.ERROR, http_method=method, api_path=path.split("?")[0],
          http_status=status, error_detail=detail[:300])


def _mode() -> str:
    s = get_settings()
    if s.github_app_id and s.github_private_key:
        return "app"
    if s.github_token:
        return "token"
    return "dry-run"


def _installation_token(installation_id: str) -> str:
    import jwt  # PyJWT

    cached = _token_cache.get(installation_id)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    s = get_settings()
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, s.github_private_key, algorithm="RS256")
    path = f"/app/installations/{installation_id}/access_tokens"
    try:
        r = httpx.post(f"{API}{path}", headers={"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"},
                       timeout=30)
    except httpx.HTTPError as e:
        _api_error("POST", path, 0, f"{type(e).__name__}: {e}")
        raise
    if r.status_code >= 400:
        _api_error("POST", path, r.status_code, r.text)
    r.raise_for_status()
    token = r.json()["token"]
    _token_cache[installation_id] = (token, now + 3000)
    return token


def _headers(installation_id: str = "") -> dict:
    s = get_settings()
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if _mode() == "app":
        h["Authorization"] = f"Bearer {_installation_token(installation_id or s.github_installation_id)}"
    elif _mode() == "token":
        h["Authorization"] = f"Bearer {s.github_token}"
    return h


def _request(method: str, path: str, installation_id: str = "", **kw):
    try:
        r = httpx.request(method, f"{API}{path}", headers={**_headers(installation_id), **kw.pop("headers", {})}, timeout=60, **kw)
    except httpx.HTTPError as e:  # network problem: no status code
        _api_error(method, path, 0, f"{type(e).__name__}: {e}")
        raise
    if r.status_code >= 400:
        _api_error(method, path, r.status_code, r.text)
        raise RuntimeError(f"GitHub {method} {path} -> {r.status_code}: {r.text[:300]}")
    return r


def _dry(action: str, **data) -> dict:
    out = get_settings().data_dir / "github_outbox.jsonl"
    with out.open("a") as fh:
        fh.write(json.dumps({"action": action, "time": time.time(), **data}) + "\n")
    return {"dry_run": True, "action": action}


# ------------------------------------------------------------------ read
def get_pull_request(repo: str, number: int, installation_id: str = "") -> dict:
    """Head commit, branches, title and author of a pull request."""
    d = _request("GET", f"/repos/{repo}/pulls/{int(number)}", installation_id).json()
    return {"number": d["number"], "title": d["title"], "author": d["user"]["login"], "head_sha": d["head"]["sha"],
            "head_ref": d["head"]["ref"], "head_repo": d["head"]["repo"]["full_name"], "base_ref": d["base"]["ref"],
            "url": d["html_url"], "state": d["state"]}


def list_pr_files(repo: str, number: int, installation_id: str = "") -> list[dict]:
    """Files changed by a pull request (name, status, additions, deletions)."""
    files, page = [], 1
    while True:
        batch = _request("GET", f"/repos/{repo}/pulls/{int(number)}/files", installation_id,
                         params={"per_page": 100, "page": page}).json()
        files += [{"filename": f["filename"], "status": f["status"], "additions": f["additions"],
                   "deletions": f["deletions"]} for f in batch]
        if len(batch) < 100 or page >= 30:
            return files
        page += 1


def get_pr_diff(repo: str, number: int, installation_id: str = "", max_chars: int = 200_000) -> str:
    """Unified diff of a pull request (truncated to max_chars)."""
    r = _request("GET", f"/repos/{repo}/pulls/{int(number)}", installation_id,
                 headers={"Accept": "application/vnd.github.v3.diff"})
    return r.text[:max_chars]


# ------------------------------------------------------------------ write
def create_check_run(repo: str, sha: str, summary: str = "Scan in progress", details_url: str = "", installation_id: str = "") -> dict:
    """Create the 'CodeGuardian AI' check run in progress (GitHub App only; otherwise a pending commit status)."""
    if _mode() == "dry-run":
        return _dry("create_check_run", repo=repo, sha=sha, summary=summary)
    if _mode() != "app":
        return set_commit_status(repo, sha, "pending", summary, details_url, installation_id)
    body = {"name": CHECK_NAME, "head_sha": sha, "status": "in_progress",
            "output": {"title": "CodeGuardian AI scan", "summary": summary}}
    if details_url:
        body["details_url"] = details_url
    d = _request("POST", f"/repos/{repo}/check-runs", installation_id, json=body).json()
    return {"check_run_id": d["id"]}


def update_check_run(repo: str, check_run_id: int, conclusion: str, title: str, summary: str,
                     annotations: list[dict] | None = None, installation_id: str = "") -> dict:
    """Complete a check run with success/failure, a summary and line annotations (max 50 per request)."""
    if _mode() == "dry-run":
        return _dry("update_check_run", repo=repo, check_run_id=check_run_id, conclusion=conclusion, title=title,
                    summary=summary, annotations=annotations or [])
    body = {"status": "completed", "conclusion": conclusion,
            "output": {"title": title, "summary": summary[:65000], "annotations": (annotations or [])[:50]}}
    _request("PATCH", f"/repos/{repo}/check-runs/{int(check_run_id)}", installation_id, json=body)
    return {"ok": True}


def set_commit_status(repo: str, sha: str, state: str, description: str, target_url: str = "", installation_id: str = "") -> dict:
    """Commit status 'CodeGuardian AI' (pending/success/failure/error) - used with a personal access token."""
    if _mode() == "dry-run":
        return _dry("set_commit_status", repo=repo, sha=sha, state=state, description=description)
    body = {"state": state, "context": CHECK_NAME, "description": description[:140]}
    if target_url.startswith("http"):
        body["target_url"] = target_url
    _request("POST", f"/repos/{repo}/statuses/{sha}", installation_id, json=body)
    return {"ok": True, "status": state}


def submit_review(repo: str, number: int, event: str, body: str, installation_id: str = "") -> dict:
    """Submit a PR review: APPROVE, REQUEST_CHANGES or COMMENT."""
    event = event.upper()
    if event not in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
        raise ValueError("event must be APPROVE, REQUEST_CHANGES or COMMENT")
    if _mode() == "dry-run":
        return _dry("submit_review", repo=repo, number=number, review_event=event, body=body)
    try:
        d = _request("POST", f"/repos/{repo}/pulls/{int(number)}/reviews", installation_id, json={"event": event, "body": body}).json()
        return {"review_id": d.get("id"), "event": event}
    except RuntimeError as e:
        # GitHub refuses approve/request-changes on your own PR (token mode) - fall back to a comment
        if "422" in str(e):
            post_comment(repo, number, f"**CodeGuardian AI review ({event})**\n\n{body}", installation_id)
            return {"event": "COMMENT", "note": "review not allowed for this account; posted as comment"}
        raise


def post_comment(repo: str, number: int, body: str, installation_id: str = "") -> dict:
    """Post a comment on a pull request."""
    if _mode() == "dry-run":
        return _dry("post_comment", repo=repo, number=number, body=body)
    d = _request("POST", f"/repos/{repo}/issues/{int(number)}/comments", installation_id, json={"body": body[:65000]}).json()
    return {"comment_id": d["id"]}


def report_status(repo: str, sha: str, conclusion: str, title: str, summary: str, details_url: str = "",
                  annotations: list[dict] | None = None, check_run_id: int = 0, installation_id: str = "") -> dict:
    """Publish the final gate result: completes the check run (App) or sets the commit status (token)."""
    if _mode() == "app" and check_run_id:
        return update_check_run(repo, check_run_id, conclusion, title, summary, annotations, installation_id)
    if _mode() == "dry-run":
        return _dry("report_status", repo=repo, sha=sha, conclusion=conclusion, title=title, summary=summary,
                    annotations=annotations or [])
    state = "success" if conclusion == "success" else "failure"
    return set_commit_status(repo, sha, state, title, details_url, installation_id)


def github_mode() -> str:
    """How this server talks to GitHub: app, token or dry-run."""
    return _mode()


TOOL_NAMES = ["get_pull_request", "list_pr_files", "get_pr_diff", "create_check_run", "update_check_run",
              "set_commit_status", "submit_review", "post_comment", "report_status", "github_mode"]
for _name in TOOL_NAMES:
    mcp.tool()(globals()[_name])

if __name__ == "__main__":
    from mcp_servers.common_server import run

    run(mcp, 8103)
