# Monitoring with Prometheus and Grafana

Every CodeGuardian service has a `GET /metrics` page in Prometheus format. Prometheus collects them every
10–15 seconds, and Grafana shows them on the **CodeGuardian AI - Monitoring** dashboard. Alert rules warn
when something goes wrong.

```
 orchestrator :8000/metrics ─┐
 5 agents  :8201-8205/metrics ├──►  Prometheus :9090  ──►  Grafana :3000  (dashboard + alerts)
 3 MCP     :8101-8103/metrics ┘        (alerts.yml)
```

## Run it on your laptop (app with uvicorn, monitoring in Docker)

Needs Docker Desktop running.

```powershell
# window 1 - the app
.venv\Scripts\activate
uvicorn services.orchestrator.main:app --port 8000

# window 2 - Prometheus + Grafana
docker compose -f docker-compose.monitoring.yml up -d
```

1. **Prometheus:** open http://localhost:9090 → *Status → Target health*. `orchestrator` should be **UP**.
   The agent and MCP targets show DOWN in this mode - that is expected, because everything runs inside the
   orchestrator on port 8000.
2. **Grafana:** open http://localhost:3000, log in with `admin` / `admin` (it asks you to change it), then
   *Dashboards → CodeGuardian → CodeGuardian AI - Monitoring*.
3. Run a few scans and watch the dashboard fill in (it refreshes every 10 seconds). Either click **Start scan**
   on http://localhost:8000 a few times (also try *Corrupt the report once / every time*), or in a third window run
   `python scripts/demo_traffic.py`, which starts 6 scans for you (normal, recovered and failed).

Stop it with `docker compose -f docker-compose.monitoring.yml down`.

## Run the full stack in Docker

`docker compose up --build` now also starts Prometheus (http://localhost:9090) and Grafana
(http://localhost:3000). Here all 9 services run separately, so **Services up** shows 9.

## What the dashboard shows

| Section | Panels |
|---|---|
| Overview | scans, running now, failed scans, average scan time, PR block rate, validator rejection rate, services up, findings, critical findings, report rebuilds, human overrides, LLM tokens |
| Scans | scans per minute by result, scan time (median and 95th percentile), findings by severity, PR decisions, code validation results |
| Agents (A2A) | call time per agent (95th percentile), calls by result (success / retry / failure) |
| MCP tools | tool calls per minute, slowest tools |
| AI model and API | LLM tokens and calls per agent (cost), API requests by route and status |
| Alerts | alerts that are firing now |

## Alerts (`prometheus/alerts.yml`)

| Alert | When it fires |
|---|---|
| OrchestratorDown | Prometheus cannot reach the orchestrator for 1 minute |
| ScanFailures | any scan failed in the last 15 minutes |
| AgentCallFailures | an agent failed even after the retry |
| SlowScans | 95% of scans take over 5 minutes |
| HighPRBlockRate | over 80% of at least 5 PRs blocked in an hour (false alarms?) |
| HighLLMTokenUse | over 2 million Azure OpenAI tokens in an hour (cost) |

See them in Prometheus → *Alerts*, and in the dashboard's Alerts table.

**To Slack:** Prometheus sends firing alerts to Alertmanager (`alertmanager/alertmanager.yml`), which posts them to the
Slack channel of `SLACK_WEBHOOK_URL` (from `.env`) and posts again when an alert is resolved:
```powershell
docker compose -f docker-compose.alerts.yml up -d                 # Alertmanager, http://localhost:9093
docker compose -f docker-compose.monitoring.yml restart prometheus # reload prometheus-local.yml (it points at :9093)
```
Quick test: scan a repository that does not exist (e.g. `nobody/does-not-exist`) -> *ScanFailures* fires within ~20 s
-> Slack message ~10 s later.

## Metric names (all start with `codeguardian_`)

`scans_total{mode,status,decision}`, `scan_duration_seconds`, `scans_in_progress`, `findings_total{severity}`,
`pr_decisions_total{decision}`, `human_overrides_total{action}`, `report_rebuilds_total`,
`agent_calls_total{agent,outcome}`, `agent_call_duration_seconds{agent}`, `scanned_files_total`,
`scanner_findings_total{source}`, `validation_findings_total{outcome}`, `report_validations_total{status,validator}`,
`gate_evaluations_total{decision}`, `llm_calls_total{agent}`, `llm_tokens_total{agent}`,
`mcp_tool_calls_total{server,tool,outcome}`, `mcp_tool_duration_seconds{server,tool}`,
`http_requests_total{method,route,status}`, `http_request_duration_seconds{method,route}`.

The web page's own dashboard tiles now read `/api/metrics` (JSON); `/metrics` is for Prometheus.

## On Azure

Two options:
- **Same as local:** add Prometheus and Grafana as two more Container Apps in the same environment, using the
  files in this folder (Prometheus with internal ingress, Grafana with external ingress and a strong admin password).
  Change the targets in `prometheus.yml` to the Container Apps' internal names.
- **Managed:** Azure Monitor managed service for Prometheus + Azure Managed Grafana, then import
  `grafana/dashboards/codeguardian.json` into Azure Managed Grafana (*Dashboards → Import*).

App Insights logging (from the earlier phases) still works alongside this.
