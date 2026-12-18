# CodeGuardian AI - design note

## 1. Architecture in one picture

```mermaid
flowchart LR
  GH[GitHub PR webhook] -->|signed HMAC| ORC
  U[User / web screen] -->|POST /scans| ORC
  subgraph ACA[Azure Container Apps environment]
    ORC[Orchestrator<br/>FastAPI + LangGraph<br/>external ingress]
    ORC -- A2A --> SC[Scanner agent]
    ORC -- A2A --> VA[Code Validation agent]
    ORC -- A2A --> RA[Report Generator agent]
    ORC -- A2A --> RV[Report Validation agent]
    ORC -- A2A --> PG[PR Gate agent]
    SC -- MCP --> AM[analysis-mcp<br/>Semgrep Bandit Ruff pip-audit Gitleaks]
    SC -- MCP --> RM[repo-mcp]
    VA -- MCP --> RM
    RV -- MCP --> RM
    PG -- MCP --> GM[github-mcp]
    ORC -- MCP --> GM
  end
  SC & VA & RV -.-> AOAI[(Azure OpenAI)]
  SC -.-> SRCH[(Azure AI Search<br/>OWASP / CWE / standards)]
  VA & RA & ORC -.-> COS[(Cosmos DB<br/>memory)]
  RA -.-> BLOB[(Blob Storage<br/>reports)]
  RV -.optional.-> FDY[Foundry Agent Service<br/>report-validator]
```

## 2. Key design decisions

| Decision | Why |
|---|---|
| Deterministic tools find evidence; the LLM explains, adds and validates | The LLM must never invent a file, line or CVE. Every finding carries an exact evidence snippet that two agents re-check against the code. |
| The PR gate decision is plain code | Simple, auditable, cannot be talked out of a block by a prompt injection in the scanned code. |
| Fail closed | Any error, timeout or a report that fails validation twice blocks the PR. |
| Two validation agents | Code Validation removes false positives *before* reporting; Report Validation checks the finished report (mechanical checks in code + LLM judgement). |
| A model cannot overrule two tools alone | If the LLM doubts a vulnerability that two independent tools agree on, it is kept for human review. This limits the damage of a prompt injection. |
| Local-first, Azure-ready | Every Azure dependency has a free local stand-in (SQLite, folder, local index), selected only by configuration. The same code runs on a laptop, in Docker Compose and on Azure Container Apps. |
| One finding schema everywhere | Pydantic `Finding` model shared by all agents; makes validation, storage and comparison easy. |

## 3. Memory

| Type | What | Where |
|---|---|---|
| Short-term (working) | state of one scan/PR: files, candidates, retries, decision | LangGraph state + SQLite checkpointer (thread per scan) - survives restarts, enables the human-review pause |
| Long-term: findings history | fingerprinted findings per repository; new / existing / fixed tagging | Cosmos DB `findings` (local: SQLite) |
| Long-term: feedback | false positive / accepted risk decisions with user and time; suppressed on the next scan but listed in the appendix | Cosmos DB `feedback` |
| Audit | human overrides of blocked PRs | Cosmos DB `overrides` |
| Semantic | "similar past findings" given to the validator for consistent decisions | BM25 over findings history (local); separate Azure AI Search index on Azure |

## 4. LangGraph vs Microsoft Agent Framework (Phase 11B)

Both implementations reuse the same agent functions; only the orchestration differs.
LangGraph: `services/orchestrator/graph.py`. MAF: `maf_track/pr_gate_maf.py`.

| Aspect | LangGraph (main orchestrator) | Microsoft Agent Framework (track) |
|---|---|---|
| Lines of code | ~360 (full workflow: 9 nodes, retries, fail, publish, human review) | ~140 (scanner, validator, gate; sequential + concurrent variants) |
| Model of the workflow | Typed shared state + nodes + conditional edges | Executors that pass messages along edges |
| State handling | One state object with reducers (e.g. parallel results merged with `operator.add`) | Each message carries what the next step needs; shared state via `ctx.set_state` |
| Parallelism | `Send` fan-out, reducers merge results | `add_fan_out_edges` / `add_fan_in_edges` (fan-in receives a list) |
| Conditional routing / loops | `add_conditional_edges` (report rebuild loop, fail routing) | switch-case / multi-selection edge groups |
| Human-in-the-loop | `interrupt()` + `Command(resume=...)`, run waits in the checkpointer | `request_info` / response handling in workflows |
| Checkpointing | Built-in checkpointers (SQLite, Postgres, ...) | `CheckpointStorage` on the workflow builder |
| Agents with tools | Any LangChain model + tools (MCP adapters) | `Agent(client, tools=[...])`, MCP tools built in |
| Observability | LangSmith or OpenTelemetry via our logging | OpenTelemetry built in; integrates with Foundry tracing |
| Deployment | Our FastAPI container on Container Apps | Same container approach, or host agents in Foundry / Azure Functions |
| Maturity / churn | Stable 1.x APIs | 1.x but fast-moving; several packages still preview |

**Verdict for this project:** LangGraph is the main orchestrator because the workflow needs conditional retries,
fail-closed routing and a pausable human review with a persistent checkpoint, which LangGraph expresses compactly.
MAF was quicker for the simple sequential/concurrent chain and is the natural fit when agents are hosted in
Foundry. Both produce the same gate decisions on the test PRs (the decision is code in both).

## 5. What worked, what was hard

* Worked: merging multiple tools (Bandit + built-in + Ruff) into one finding raised confidence and removed duplicates;
  the evidence check in two places caught every hallucinated finding in testing.
* Hard: tools label the same weakness differently (Bandit B307 says CWE-78 for eval); solved with CWE "families"
  and per-rule overrides.
* Hard: library versions - the Microsoft Agent Framework needs MCP 2.x while LangChain's MCP adapters need 1.x,
  so the MAF track has its own requirements file.
* Limitation: the built-in rules were developed together with the seeded repository, so the seeded-repo score is
  optimistic. Always also evaluate on a repository the rules have not seen.

## 6. Improvement ideas

Auto-fix suggestions as PR suggestions; JavaScript AST rules; per-team rule packs from the coding-standards index;
dependency reachability analysis; a Postgres checkpointer for multi-replica orchestrators.
