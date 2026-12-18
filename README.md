# CodeGuardian AI

An agentic AI code reviewer, vulnerability scanner and Pull Request security gate, built with LangChain, LangGraph,
RAG, memory, MCP, A2A and Microsoft's agent platform, and deployable on Azure Container Apps.

It scans a repository (or the changed files of a PR), finds **vulnerabilities, bugs, errors and code smells**
(critical / major / minor / info), double-checks them, writes an **HTML + PDF + JSON report**, and on GitHub
**approves or blocks the PR**.

```
Webhook / API ──> Orchestrator (LangGraph) ──A2A──> Scanner ──MCP──> analysis-mcp (Semgrep, Bandit, Ruff, pip-audit, Gitleaks)
                                           ──A2A──> Code Validation ──MCP──> repo-mcp
                                           ──A2A──> Report Generator
                                           ──A2A──> Report Validation (local or Foundry Agent Service)
                                           ──A2A──> PR Gate ──MCP──> github-mcp
        Azure OpenAI (reasoning) · Azure AI Search (OWASP/CWE knowledge) · Cosmos DB (memory) · Blob (reports)
```
The full diagram and design decisions are in [docs/design_note.md](docs/design_note.md).

---

## 1. Where each course topic is used (for the assessment)

| Topic | Where in the code |
|---|---|
| Agentic AI loop (perceive, reason, act, learn) | `services/scanner_agent/agent.py` (plan: inventory, rank, tools, LLM, merge), memory feedback loop |
| Single agent to multi-agent | 5 agents in `services/*_agent/` + orchestrator |
| LangChain | `AzureChatOpenAI`, structured output (`with_structured_output`), tools: `common/llm.py`, scanner, validators, `rag/retrieve.py` (LangChain tool), `common/mcp_client.py` (MCP tools as LangChain tools) |
| LangGraph | `services/orchestrator/graph.py`: typed state, parallel fan-out (`Send`), conditional retries, fail-closed routing, `interrupt()` human review, SQLite checkpointer |
| RAG + vector DB | `rag/ingest.py`, `rag/retrieve.py`, `rag/data/` (OWASP, CWE, secure-coding guide, organisation standards); Azure AI Search hybrid search or local index; citations in every finding |
| MCP | `mcp_servers/repo_mcp`, `analysis_mcp`, `github_mcp` (FastMCP, streamable HTTP, bearer token) |
| A2A | `common/a2a_util.py` (official `a2a-sdk`): agent cards at `/.well-known/agent-card.json`, JSON-RPC tasks, retry, correlation id |
| Memory | short-term: LangGraph checkpointer; long-term: `common/memory.py` (findings history, false-positive feedback, overrides; Cosmos DB or SQLite) |
| Agent chains | scan, validate, report, validate report, decide (sequential) + parallel scan groups |
| Microsoft Agent Framework | `maf_track/pr_gate_maf.py` (sequential + concurrent workflows, agent with a tool) |
| Foundry Agent Service | `infra/foundry_create_agent.py` + `services/report_validator_agent/agent.py` (hosted report-validator) |
| Containers + Azure | one `Dockerfile` per service, `docker-compose.yml`, `infra/deploy.sh` (ACR, Container Apps, Key Vault, managed identity) |
| Evaluation | `evaluation/` (seeded repo, ground truth with 37 defects, precision/recall script, 10 test PRs + PR gate check, experiment runner), `tests/` (29 tests) |
| Security / Responsible AI | prompt-injection-resistant prompts and gate, fail closed, secrets masked, Key Vault, internal-only ingress, path-traversal checks |

---

## 2. Run it on your laptop (Windows)

Needs **Python 3.11+** and **Git**. Docker Desktop is only needed for option B.

### Option A: everything in one process (quickest)

```powershell
cd codeguardian-ai
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
copy .env.example .env          # then edit .env (see below)
uvicorn services.orchestrator.main:app --port 8000
```
Open **http://localhost:8000**, keep `demo` as the repository and click **Start scan**.

### Option B: all 9 services with Docker (MCP + A2A over the network)

```powershell
copy .env.example .env          # edit it
docker compose up --build
```
Open **http://localhost:8000**. The top bar shows `agents: a2a · mcp: http`.
The analysis container also has Semgrep and Gitleaks, which don't run natively on Windows.

### Connect your Azure OpenAI / Foundry model

In `.env`:
```
AOAI_ENDPOINT=https://samradhi-foundary.openai.azure.com/
AOAI_API_KEY=<your key>
CHAT_DEPLOYMENT=gpt-6-luna
```
- Restart the app; the top bar shows `model: azure-openai:gpt-6-luna`.
- Without these values the system still works using rules only (no AI explanations or extra AI findings).
- `EMBED_DEPLOYMENT` is optional. Without it, the knowledge search is keyword-only. After setting it, run `python -m rag.ingest`.

### Monitoring dashboard (Prometheus + Grafana)

With the app running on port 8000 and Docker Desktop open:
```powershell
docker compose -f docker-compose.monitoring.yml up -d
python scripts/demo_traffic.py          # optional: runs 6 demo scans so the charts fill in
```
Open Grafana at http://localhost:3000 (admin / admin) → Dashboards → CodeGuardian → *CodeGuardian AI - Monitoring*.
Prometheus is at http://localhost:9090. Full details, panels and alert rules: `monitoring/README.md`.

### Log search (ELK: Elasticsearch, Logstash, Kibana)

Every log line is also written as JSON to `logs/*.jsonl` (scan id, agent, level, metric values; secrets masked).
Logstash ships it to Elasticsearch and Kibana shows it:
```powershell
docker compose -f docker-compose.elk.yml up -d      # Elasticsearch :9200, Logstash, Kibana :5601 (first start 1-2 min)
```
Open http://localhost:5601 → Dashboards → search *CodeGuardian* (4 dashboards, listed in monitoring/elk/README.md), or Discover and search `scan_id : "<id>"`
to see everything one scan did across all agents. Details and example searches: `monitoring/elk/README.md`.

### Slack notifications

CodeGuardian posts to a Slack channel in two ways:

| From | Message | When |
|---|---|---|
| CodeGuardian (`common/notify.py`) | :x: scan failed | a scan or PR check failed (the PR stays blocked: fail closed) |
| | :no_entry: PR blocked | the PR gate blocked a pull request (link to the report) |
| | :rotating_light: critical problems found | a repository scan found critical findings |
| Prometheus -> Alertmanager | :rotating_light: Alert / :white_check_mark: Resolved | any of the 6 alert rules starts or stops firing |

1. Slack: create a free workspace and a channel (e.g. `#codeguardian-alerts`), then https://api.slack.com/apps -> *Create New App*
   -> *From scratch* -> *Incoming Webhooks* -> switch on -> *Add New Webhook to Workspace* -> pick the channel -> copy the URL.
2. Put it in `.env`: `SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...` (secret - never commit or screenshot it).
   `SLACK_NOTIFY` picks the CodeGuardian messages (default `scan_failed,pr_blocked,critical_findings`).
3. Test: `python scripts/slack_test.py` (or `POST /notifications/slack/test`), then restart the app.
4. Prometheus alerts to Slack: `docker compose -f docker-compose.alerts.yml up -d` (Alertmanager :9093), then
   `docker compose -f docker-compose.monitoring.yml restart prometheus`.

Every Slack attempt is logged (`metric: slack_notification`) and listed on Kibana dashboard 4. A Slack problem never breaks a scan.

### Run the tests and the evaluation

```powershell
python -m pytest -q                       # 29 automated tests
python -m evaluation.evaluate             # precision / recall on the seeded repo (37 planted defects)
python -m evaluation.pr_eval              # PR gate on the 10 test PRs: decision accuracy + time per PR
python -m evaluation.run_experiments      # prompt v1 vs v2, RAG top-k 3 vs 6, with vs without RAG
```
- `evaluate` adds a row to `evaluation/results.md`; the row says which model, prompt version and RAG setting were used.
- `pr_eval` needs no GitHub: each PR is simulated on top of the seeded repo. Results go to `evaluation/pr_results.md`
  (target 100% correct, under 5 minutes per PR).
- `run_experiments` needs your Azure OpenAI settings in `.env`; without the AI model every setting gives the same numbers.
  It prints a comparison table and adds a row per setting to `results.md` - write one line there saying which setting you
  chose and why. The switches are `PROMPT_VERSION`, `RAG_ENABLED` and `RAG_TOP_K` in `.env`.

---

## 3. The PR gate on GitHub

1. Create a **test repository** on GitHub and push the contents of `evaluation/seeded_repo/` to its `main` branch.
2. Create a **fine-grained token** for that repository with these permissions:
   - Contents: Read
   - Pull requests: Read and write
   - Commit statuses: Read and write

   Put it in `.env` as `GITHUB_TOKEN`. A GitHub App (`GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY`) is also supported and gives real *check runs* with line annotations.
3. Open the test PRs from `evaluation/test_prs/` (instructions are in that folder).
4. Start a scan for each PR:
   - **Without a public URL:** use the web screen → **Scan a pull request** (repository + PR number).
   - **With webhooks:** on Azure, set the webhook URL to `https://<orchestrator>/webhooks/github` with content type JSON and the same `WEBHOOK_SECRET`. Locally, use a tunnel such as smee.io or ngrok. `scripts/simulate_pr_webhook.py` sends a correctly signed test event.
5. **Branch protection:** Settings → Branches → require the status check **"CodeGuardian AI"** before merging.

Notes:
- With a personal token, GitHub does not let you approve your own PR, so the "review" is posted as a comment. The commit status still controls the merge.
- With no token at all, the gate runs in **dry-run** and writes what it *would* post to `data/github_outbox.jsonl`.

---

## 4. Deploy to Azure

From **Azure Cloud Shell (bash)** or Git Bash:
```bash
az login
bash infra/deploy.sh
```
The script creates the following in resource group `rg-codeguardian-dev`, reusing your existing Foundry/OpenAI resource:
- Container Registry and Container Apps (orchestrator external, the other 8 internal)
- AI Search, Cosmos DB (serverless) and Storage
- Key Vault and a managed identity with least-privilege roles
- Log Analytics and Application Insights

It prints the app URL and how to read the webhook secret and API key from Key Vault. Re-run it with the printed `SUF=...` to update the deployment.

The **knowledge index** has to be loaded once: put `SEARCH_ENDPOINT` in `.env`, then run `python -m rag.ingest`. This needs `EMBED_DEPLOYMENT` and access to the search service.

**Foundry Agent Service:** run `python infra/foundry_create_agent.py --test`, then set `FOUNDRY_PROJECT_ENDPOINT` for the report-validator service.

**Cost:** AI Search Basic is the most expensive part. After the demo, scale the apps to zero (command printed by the script) or delete the resource group.

---

## 5. Suggested 20-minute demo (Phase 14)

1. **Full repository scan:** Start scan on `demo` → open the HTML report (executive summary, findings with evidence, CWE/OWASP, fix, citations).
2. **Blocked PR:** scan `pr1_blocked` → failing check, REQUEST_CHANGES review and line annotations on GitHub.
3. **Approved PR:** scan `pr2_docs_only` or `pr3_clean_code` → passing check.
4. **Human override:** on the blocked run, enter a name and reason → "Approve override" → recorded (the dashboard tiles and Grafana show it).
5. **Memory:** "Mark false positive" on a code smell → scan `demo` again. It moves to *Suppressed findings*, and the rest show *existing*.
6. **Report validation:** choose "Corrupt the report once" → the report is rebuilt once and approved. Choose "every time" → it fails closed.
7. **A2A:** open `/agents` (agent cards); the scan id appears in every service's log lines.
8. **Metrics:** the dashboard tiles on the web page (`/api/metrics`), and the Grafana dashboard (Prometheus scrapes `/metrics`) - see below.

---

## 6. Project layout

```
common/          shared Finding schema, config, LLM, memory, storage, A2A + MCP helpers
mcp_servers/     repo_mcp, analysis_mcp (+ normalisers, built-in rules), github_mcp
rag/             data/ (knowledge documents), ingest.py, retrieve.py
services/        orchestrator (API, LangGraph graph, webhook, web screen), scanner_agent, validator_agent,
                 report_agent (templates/), report_validator_agent, pr_gate_agent
monitoring/      Prometheus config + alert rules, Grafana dashboard (see monitoring/README.md)
evaluation/      seeded_repo/, ground_truth.csv, evaluate.py, pr_eval.py, run_experiments.py, results.md, test_prs/
maf_track/       Microsoft Agent Framework PR-gate workflows (own requirements.txt)
infra/           deploy.sh (Azure), foundry_create_agent.py
tests/           pytest suite
docs/            design_note.md (architecture, memory, LangGraph vs MAF comparison)
```

---

## 7. Honest notes and limitations

- **The perfect seeded-repo score is optimistic.** The built-in rules were written together with this test repository.
  For a fair number, also scan a repository the rules have not seen (one you own or are allowed to test) and label its defects.
- **What was tested:**
  - locally: in one process, and as 9 separate services over A2A + MCP;
  - with a stand-in Azure OpenAI server: AI findings kept, hallucinated finding rejected.
- **What was not tested:**
  - the Docker images were not built here, because Docker Hub wasn't reachable from the build machine (the same commands were run as processes);
  - `infra/deploy.sh` and the Foundry script were not run against a real Azure subscription.
- Foundry Agent Service and the Microsoft Agent Framework change quickly; versions used are pinned in the requirements files.
- **Not included:** dynamic testing (DAST) and auto-fix commits (out of scope in the project guide).
