"""JSON log lines for the ELK stack: fields Kibana relies on, metric values as fields, secrets masked."""
import json
import logging

from common.log import JsonFormatter, correlation_id


def _line(msg, *args, extra=None, exc=False):
    rec = logging.LogRecord("codeguardian.scanner", logging.INFO, __file__, 1, msg, args, None)
    if exc:
        try:
            raise ValueError("boom")
        except ValueError:
            import sys

            rec.exc_info = sys.exc_info()
    for k, v in (extra or {}).items():
        setattr(rec, k, v)
    rec.correlation_id = correlation_id.get()
    return json.loads(JsonFormatter("codeguardian").format(rec))


def test_core_fields():
    token = correlation_id.set("scan-123")
    try:
        d = _line("hello %s", "world")
    finally:
        correlation_id.reset(token)
    assert d["message"] == "hello world" and d["component"] == "scanner" and d["scan_id"] == "scan-123"
    assert d["level"] == "INFO" and d["service"] == "codeguardian" and d["ts"].endswith("+00:00")


def test_metric_values_become_fields_and_bools_numbers():
    d = _line("METRIC validation {}", extra={"custom_dimensions": {"metric": "validation", "validated": 5, "llm": True, "sev": {"a": 1}}})
    assert d["metric"] == "validation" and d["validated"] == 5 and d["llm"] == 1
    assert json.loads(d["sev"]) == {"a": 1}


def test_secrets_are_masked():
    d = _line("calling with token=ghp_abcdefghijklmnopqrstuvwxyz123456 and api_key: sk-secretsecretsecretsecret1")
    assert "ghp_" not in d["message"] and "sk-secret" not in d["message"] and "***" in d["message"]


def test_exception_type_recorded():
    d = _line("failed", exc=True)
    assert d["error_type"] == "ValueError" and "boom" in d["exception"]


def test_agent_and_tool_events_are_logged(tmp_path, monkeypatch):
    import json
    import logging

    from common import log as cglog
    from common.metrics import timed_agent_call, timed_tool_call

    records = []

    class _Grab(logging.Handler):
        def emit(self, record):
            records.append(json.loads(cglog.JsonFormatter("test").format(record)))

    h = _Grab()
    logging.getLogger("codeguardian.telemetry").addHandler(h)
    try:
        cglog.current_repo.set("acme/shop")
        with timed_agent_call("validator", action="run"):
            pass
        try:
            with timed_tool_call("repo", "read_file"):
                raise RuntimeError("boom")
        except RuntimeError:
            pass
    finally:
        logging.getLogger("codeguardian.telemetry").removeHandler(h)
    agent, tool = records
    assert agent["metric"] == "agent_completed" and agent["agent"] == "validator" and agent["outcome"] == "success"
    assert agent["repo"] == "acme/shop" and isinstance(agent["duration_ms"], float)
    assert tool["metric"] == "mcp_tool_call" and tool["mcp_tool"] == "read_file" and tool["outcome"] == "failure"
    assert tool["level"] == "WARNING"
