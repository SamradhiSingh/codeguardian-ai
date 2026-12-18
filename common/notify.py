"""Slack notifications (incoming webhook).

CodeGuardian posts to a Slack channel when something needs a person's attention:
  * scan_failed        - a scan or PR check failed (PR checks fail closed, so the PR is blocked)
  * pr_blocked         - the PR gate blocked a pull request (waiting for human review)
  * critical_findings  - a repository scan found critical problems

Set SLACK_WEBHOOK_URL in .env (Slack app -> Incoming Webhooks). Choose the events with SLACK_NOTIFY
(comma separated, default: all three). Without a URL nothing is sent and scans work as before.
A failed Slack call never breaks a scan; every attempt is logged as a `slack_notification` event for Kibana.
The webhook URL is a secret: it is never logged (the log masker hides it as well).
"""
from __future__ import annotations

import httpx

from .config import get_settings
from .log import event, get_logger

log = get_logger("slack")
COLORS = {"scan_failed": "#B4232A", "pr_blocked": "#D9480F", "critical_findings": "#B4232A", "test": "#2F55D4"}


def enabled(kind: str) -> bool:
    s = get_settings()
    wanted = {k.strip() for k in s.slack_notify.split(",") if k.strip()}
    return bool(s.slack_webhook_url) and (kind == "test" or kind in wanted)


async def send(kind: str, title: str, text: str, fields: dict | None = None, link: str = "", scan_id: str = "",
               repo: str = "") -> bool:
    """Post one message. Returns True when Slack accepted it. Never raises."""
    if not enabled(kind):
        return False
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
              {"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]
    if fields:
        blocks.append({"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{v}"} for k, v in list(fields.items())[:10]]})
    if link:
        blocks.append({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open report"},
                                                         "url": link}]})
    payload = {"text": f"{title}: {text}"[:3000],  # shown in phone / desktop notifications
               "attachments": [{"color": COLORS.get(kind, "#2F55D4"), "blocks": blocks}]}
    status, ok, detail = 0, False, ""
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(get_settings().slack_webhook_url, json=payload)
        status, ok = r.status_code, r.status_code == 200
        detail = "" if ok else r.text[:200]
    except Exception as e:  # network problem, bad URL...
        detail = f"{type(e).__name__}: {e}"[:200]
    event(log, "slack_notification", 20 if ok else 30, kind=kind, outcome="success" if ok else "failure",
          http_status=status, repo=repo, **({"error_detail": detail} if detail else {}))
    return ok


def _base() -> str:
    return get_settings().public_base_url.rstrip("/")


async def scan_failed(scan_id: str, mode: str, repo: str, reason: str) -> None:
    what = "Pull request check" if mode == "pr" else "Repository scan"
    extra = " The pull request is *blocked* until it is fixed (fail closed)." if mode == "pr" else ""
    await send("scan_failed", f":x: {what} failed", f"*{repo}*{extra}\n>{reason[:400]}",
               {"Repository": repo, "Scan ID": f"`{scan_id}`"}, scan_id=scan_id, repo=repo)


async def scan_finished(scan_id: str, mode: str, repo: str, decision: str | None, counts: dict, total: int,
                        pr_number: int | None = None, blocking: int = 0) -> None:
    fields = {"Repository": repo, "Scan ID": f"`{scan_id}`",
              "Critical / Major": f"{counts.get('critical', 0)} / {counts.get('major', 0)}", "All findings": str(total)}
    link = f"{_base()}/scans/{scan_id}/report.html"
    if mode == "pr" and decision == "block":
        fields["Blocking"] = str(blocking)
        await send("pr_blocked", f":no_entry: PR #{pr_number} blocked", f"*{repo}* - {blocking} problem(s) must be fixed "
                   "before merging. A reviewer can override with a reason in CodeGuardian.", fields, link, scan_id, repo)
    elif mode == "repo" and counts.get("critical", 0):
        await send("critical_findings", f":rotating_light: {counts['critical']} critical problem(s) found",
                   f"Scan of *{repo}* finished: {total} findings, {counts['critical']} critical.", fields, link, scan_id, repo)
