"""Slack notifications: sent only when configured, the right message per event, never raises, URL never logged."""
import asyncio
import json
import logging

import httpx
import pytest

from common import config, notify
from common import log as cglog

URL = "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXX"


@pytest.fixture
def slack(monkeypatch):
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, text="ok")

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("SLACK_WEBHOOK_URL", URL)
    monkeypatch.delenv("SLACK_NOTIFY", raising=False)
    config.get_settings.cache_clear()
    yield sent
    config.get_settings.cache_clear()


def _records():
    rec = []

    class G(logging.Handler):
        def emit(self, r):
            rec.append(json.loads(cglog.JsonFormatter("t").format(r)))

    logging.getLogger("codeguardian.slack").addHandler(G())
    return rec


def test_nothing_sent_without_url(monkeypatch):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    config.get_settings.cache_clear()
    assert asyncio.run(notify.send("test", "t", "x")) is False
    config.get_settings.cache_clear()


def test_pr_blocked_and_critical_and_failed(slack):
    rec = _records()
    asyncio.run(notify.scan_finished("pr-1", "pr", "acme/shop", "block", {"critical": 1, "major": 2}, 3, 7, 1))
    asyncio.run(notify.scan_finished("repo-1", "repo", "demo", "none", {"critical": 10}, 39))
    asyncio.run(notify.scan_finished("repo-2", "repo", "demo", "none", {"critical": 0, "major": 3}, 3))  # no message
    asyncio.run(notify.scan_finished("pr-2", "pr", "acme/shop", "approve", {}, 0, 8))  # no message
    asyncio.run(notify.scan_failed("repo-3", "repo", "nobody/missing", "prepare_repo: git clone failed"))
    titles = [m["attachments"][0]["blocks"][0]["text"]["text"] for m in slack]
    assert titles == [":no_entry: PR #7 blocked", ":rotating_light: 10 critical problem(s) found", ":x: Repository scan failed"]
    assert "report.html" in json.dumps(slack[0])
    events = [r for r in rec if r.get("metric") == "slack_notification"]
    assert [e["kind"] for e in events] == ["pr_blocked", "critical_findings", "scan_failed"]
    assert all(e["outcome"] == "success" for e in events)
    assert "hooks.slack.com" not in json.dumps(rec)


def test_slack_error_never_raises(monkeypatch):
    def handler(request):
        return httpx.Response(404, text="no_service")

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("SLACK_WEBHOOK_URL", URL)
    config.get_settings.cache_clear()
    assert asyncio.run(notify.send("test", "t", "x")) is False
    config.get_settings.cache_clear()


def test_event_filter(slack, monkeypatch):
    monkeypatch.setenv("SLACK_NOTIFY", "scan_failed")
    config.get_settings.cache_clear()
    asyncio.run(notify.scan_finished("pr-1", "pr", "acme/shop", "block", {"critical": 1}, 1, 7, 1))
    asyncio.run(notify.scan_failed("pr-2", "pr", "acme/shop", "boom"))
    assert len(slack) == 1 and "blocked" in slack[0]["text"]


def test_webhook_url_is_masked_in_logs():
    assert "XXXX" not in cglog._mask(f"posting to {URL} failed")
