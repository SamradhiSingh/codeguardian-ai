"""Logging helper: every line carries the scan id (correlation id) so one scan can be traced across services.

Three outputs:
- console: short human-readable lines (as before);
- JSON lines file in LOG_DIR (default ./logs): one JSON object per line, read by Logstash and stored in
  Elasticsearch for Kibana (docker-compose.elk.yml). Turn off with LOG_JSON_FILE=0;
- Application Insights, when APPLICATIONINSIGHTS_CONNECTION_STRING is set (Phase 13).

Metric events (metric(...)) become top-level JSON fields (findings, critical, tokens, decision, ...), so Kibana can
chart them without parsing the message.
"""
from __future__ import annotations

import contextvars
import datetime as dt
import json
import logging
import os
import re
import socket
import time
from pathlib import Path

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")
# repository of the scan in progress (set by the orchestrator), added to agent / MCP tool events for filtering
current_repo: contextvars.ContextVar[str] = contextvars.ContextVar("current_repo", default="")
# agent currently running (scanner, validator, ...), added to LLM call events
current_agent: contextvars.ContextVar[str] = contextvars.ContextVar("current_agent", default="")
_configured = False

# Never ship secrets to the log store, whatever a message contains.
_SECRET = re.compile(r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|"
                     r"hooks\.slack\.com/services/[A-Za-z0-9/_-]+|xox[abposr]-[A-Za-z0-9-]{10,}|"
                     r"(?i:(?:api[_-]?key|password|secret|token)\s*[=:]\s*)[^\s,;\"']+)")
_SKIP = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime", "correlation_id", "custom_dimensions"}


def _mask(text: str) -> str:
    return _SECRET.sub("***", text)


class _CorrelationFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.correlation_id = correlation_id.get()
        return True


def _trace_ids() -> tuple[str, str]:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")
    except Exception:
        pass
    return "", ""


class JsonFormatter(logging.Formatter):
    """One JSON object per line: what Logstash reads (field names match monitoring/elk/elasticsearch/index-template.json)."""

    def __init__(self, service: str):
        super().__init__()
        self.service = service
        self.host = socket.gethostname()

    def format(self, record: logging.LogRecord) -> str:
        logger = record.name
        out = {
            "ts": dt.datetime.fromtimestamp(record.created, dt.timezone.utc).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "service": self.service,
            "component": logger.split(".", 1)[1].split(".")[0] if "." in logger else logger,
            "logger": logger,
            "scan_id": getattr(record, "correlation_id", "-"),
            "message": _mask(record.getMessage()),
            "host": self.host,
        }
        trace_id, span_id = _trace_ids()
        if trace_id:
            out["trace_id"], out["span_id"] = trace_id, span_id
        dims = getattr(record, "custom_dimensions", None) or {}
        for k, v in dims.items():  # metric events: metric name + its values as top-level fields
            if isinstance(v, bool):
                v = int(v)  # keeps numeric fields numeric in Elasticsearch
            elif not isinstance(v, (int, float, str)) and v is not None:
                v = json.dumps(v, default=str)
            out[k] = v
        for k, v in record.__dict__.items():  # anything passed with extra={...}
            if k not in _SKIP and k not in out and isinstance(v, (int, float, str, bool)):
                out[k] = int(v) if isinstance(v, bool) else v
        if record.exc_info:
            out["exception"] = _mask(self.formatException(record.exc_info))
            out["error_type"] = record.exc_info[0].__name__ if record.exc_info[0] else ""
        return json.dumps(out, default=str)


class _AppendCloseFileHandler(logging.Handler):
    """Opens, appends one line and closes the file for every record.
    Keeping the file open (the normal FileHandler) hides its growth from Docker Desktop bind mounts on Windows,
    so Logstash in a container would only see the first lines. Simple size-based rotation: 20 MB x 5 files."""

    def __init__(self, path: Path, max_bytes: int = 20_000_000, backups: int = 5):
        super().__init__()
        self.path, self.max_bytes, self.backups = path, max_bytes, backups

    def _rotate(self) -> None:
        for i in range(self.backups - 1, 0, -1):
            src = self.path.with_name(f"{self.path.name}.{i}")
            if src.exists():
                src.replace(self.path.with_name(f"{self.path.name}.{i + 1}"))
        self.path.replace(self.path.with_name(f"{self.path.name}.1"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record) + "\n"
            self.acquire()
            try:
                if self.path.exists() and self.path.stat().st_size + len(line) > self.max_bytes:
                    self._rotate()
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(line)
            finally:
                self.release()
        except Exception:
            self.handleError(record)


def _json_file_handler() -> logging.Handler | None:
    if os.getenv("LOG_JSON_FILE", "1").lower() in ("0", "false", "no"):
        return None
    log_dir = Path(os.getenv("LOG_DIR") or Path(__file__).resolve().parent.parent / "logs")
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    service = os.getenv("SERVICE_NAME") or "codeguardian"
    # One file per process (several containers can share the folder); 20 MB x 5 files, then the oldest is dropped.
    path = log_dir / f"{service}-{socket.gethostname()}.jsonl"
    handler = _AppendCloseFileHandler(path)
    handler.setFormatter(JsonFormatter(service))
    handler.addFilter(_CorrelationFilter())
    return handler


def get_logger(name: str) -> logging.Logger:
    global _configured
    if not _configured:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(correlation_id)s] %(name)s: %(message)s"))
        handler.addFilter(_CorrelationFilter())
        root = logging.getLogger("codeguardian")
        root.addHandler(handler)
        json_handler = _json_file_handler()
        if json_handler:
            root.addHandler(json_handler)
        root.setLevel(os.getenv("LOG_LEVEL", "INFO"))
        root.propagate = False
        conn = os.getenv("APPLICATIONINSIGHTS_CONNECTION_STRING")
        if conn:
            try:  # optional dependency
                from azure.monitor.opentelemetry import configure_azure_monitor

                configure_azure_monitor(connection_string=conn, logger_name="codeguardian")
            except Exception as e:  # pragma: no cover
                root.warning("Application Insights not enabled: %s", e)
        _configured = True
    return logging.getLogger(f"codeguardian.{name}")


def metric(logger: logging.Logger, name: str, **values) -> None:
    """Structured metric line (scan duration, tokens, findings by severity...).
    Shows up as top-level fields in Kibana and as customDimensions in App Insights."""
    dims = {"metric": name, **values}
    if "repo" not in dims and current_repo.get():  # lets every Kibana dashboard filter by repository
        dims["repo"] = current_repo.get()
    logger.info("METRIC %s %s", name, json.dumps(values, default=str), extra={"custom_dimensions": dims})
    from common.metrics import record_event  # Prometheus counters (scraped from /metrics)

    record_event(name, values)


def event(logger: logging.Logger, name: str, level: int = logging.INFO, **values) -> None:
    """Structured log-only event (agent finished, MCP tool call, GitHub API error) for Kibana.
    Unlike metric(), it does not touch the Prometheus counters (those are counted where they happen)."""
    logger.log(level, "EVENT %s %s", name, json.dumps(values, default=str),
               extra={"custom_dimensions": {"metric": name, **values}})


class Timer:
    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *a):
        self.seconds = round(time.perf_counter() - self.start, 2)
