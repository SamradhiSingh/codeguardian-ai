"""Prometheus metrics: events become counters and /metrics serves them."""
from common import metrics
from common.log import get_logger, metric


def _value(text: str, line_start: str) -> float:
    return sum(float(l.rsplit(" ", 1)[1]) for l in text.splitlines() if l.startswith(line_start))


def test_metric_events_update_prometheus_counters():
    before = _value(metrics.exposition()[0].decode(), 'codeguardian_findings_total{severity="critical"}')
    metric(get_logger("test"), "scan_finished", mode="repo", status="completed", findings=3, critical=2, major=1, minor=0, info=0)
    metrics.record_scan({"mode": "pr", "status": "blocked", "decision": "block", "started": 1.0, "finished": 3.0})
    body, ctype = metrics.exposition()
    text = body.decode()
    assert ctype.startswith("text/plain")
    assert _value(text, 'codeguardian_findings_total{severity="critical"}') == before + 2
    assert _value(text, 'codeguardian_pr_decisions_total{decision="block"}') >= 1
    assert "codeguardian_scan_duration_seconds_bucket" in text


def test_orchestrator_serves_prometheus_and_json_metrics():
    from fastapi.testclient import TestClient
    from services.orchestrator.main import app

    with TestClient(app) as c:
        prom = c.get("/metrics")
        assert prom.status_code == 200 and "codeguardian_scans_total" in prom.text
        assert "scans" in c.get("/api/metrics").json()
