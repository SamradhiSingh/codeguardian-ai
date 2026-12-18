# ELK stack for CodeGuardian logs

| Part | What it does here | Where |
|---|---|---|
| **CodeGuardian** (`common/log.py`) | Writes every log line twice: readable text to the console and one JSON object per line to `logs/*.jsonl` (secrets masked) | your PC or the service containers |
| **Logstash** | Reads `logs/*.jsonl`, sets the time, sends each line to Elasticsearch | container `logstash` |
| **Elasticsearch** | Stores and indexes the lines in daily indexes `codeguardian-logs-YYYY.MM.DD`, kept 14 days | container `elasticsearch`, http://localhost:9200 |
| **Kibana** | Search (Discover) and 4 CodeGuardian dashboards (see below) | container `kibana`, http://localhost:5601 |
| `elk-setup` | One-off: index template (field types), 14-day retention, data view, dashboard import | exits when done |

Prometheus/Grafana answer "how many / how fast"; ELK answers "what exactly happened in this scan, and why".

## Run
```powershell
docker compose -f docker-compose.elk.yml up -d        # first start: 1-2 minutes
docker compose -f docker-compose.elk.yml logs elk-setup   # should end with "ELK setup done"
uvicorn services.orchestrator.main:app --port 8000    # run a scan in the web page
```
Open http://localhost:5601 -> menu -> **Dashboards** -> search **CodeGuardian** (time range: last 24 hours).

| Dashboard | Answers | Filters |
|---|---|---|
| 1. Overview | Is CodeGuardian healthy? Scans, failures, findings by severity and repository, PR decisions, errors, failed scans and why | Repository, Mode |
| 2. Agent and MCP Logs | What is each agent / MCP tool doing? Runs, time, failures, GitHub API errors, AI tokens per agent | Agent, MCP tool, Repository |
| 3. Error Investigation | What went wrong and where? Errors by type and component, scans affected, trace IDs | Trace ID, Scan ID, Level, Repository |
| 4. PR Gate, Quality and Safety | What was blocked and who overrode it, false alarms removed, report checks, safety rules triggered | Repository, Decision |

Every single log line: Kibana **Discover** (data view *CodeGuardian logs*).

The log events behind them: `scan_finished`, `scan_failed`, `scan_group`, `validation`, `report_built`, `report_validation`,
`gate_decision`, `agent_completed`, `mcp_tool_call`, `github_api_error`, `llm_call`, `http_request`, `human_review`, `guardrail`
(field `metric`). Re-import after a change: `powershell -ExecutionPolicy Bypass -File monitoring\elk\import-dashboard.ps1`.

## Each JSON line
`ts, level, service, component (orchestrator, scanner, validator, report, report-validator, pr-gate, ...), logger,
scan_id, message, host`, plus `trace_id/span_id` when tracing is on, `exception/error_type` on errors, and for metric
events the metric name and its values as fields: `scan_finished` (mode, status, decision, findings, critical, major,
minor, info, candidates, rejected, tokens, duration_seconds), `scan_group` (files, static, llm, tokens, llm_calls),
`validation` (validated, rejected, suppressed), `report_built`, `report_validation`, `gate_decision`, `scan_failed`.

## Useful searches in Discover (KQL)
| Question | Query |
|---|---|
| Everything one scan did, across all agents | `scan_id : "repo-20261218-101923-54da16"` |
| Errors only | `level : ("ERROR" or "CRITICAL")` |
| Scans that failed | `metric : "scan_failed"` |
| Blocked pull requests | `metric : "gate_decision" and decision : "block"` |
| Scans with critical findings | `metric : "scan_finished" and critical > 0` |
| Findings the validator rejected | `metric : "validation" and rejected > 0` |
| Slow scans | `metric : "scan_finished" and duration_seconds > 60` |

## Notes
- Local demo settings: one node, security off, ports bound to 127.0.0.1 only. For a shared or cloud setup turn on
  `xpack.security` (passwords + TLS) or use Elastic Cloud on Azure.
- Lines that are not valid JSON are still stored, tagged `_jsonparsefailure`.
- Turn the JSON file off with `LOG_JSON_FILE=0`; change the folder with `LOG_DIR`.
- Dashboard source: `kibana/make_kibana_objects.py` -> `kibana/codeguardian.ndjson`.
