"""Builds codeguardian.ndjson: four Kibana dashboards for CodeGuardian (Lens charts, saved searches, dropdown filters).

  1. Overview                       - is CodeGuardian healthy?
  2. Agent and MCP Logs             - what is each agent / MCP tool doing?
  3. Error Investigation            - what went wrong, and where?
  4. PR Gate, Quality and Safety    - what was blocked, which false alarms were removed, which safety rules kicked in?

The panel library below has more charts than the dashboards use; only the ones placed on a dashboard are exported.
For everything else (every single log line) use Kibana Discover.

The data view (codeguardian-logs) is created by setup.sh through the data views API, so these objects refer to it by id.

  python monitoring/elk/kibana/make_kibana_objects.py
"""
import json
from pathlib import Path

DV = "codeguardian-logs"
OUT = Path(__file__).with_name("codeguardian.ndjson")
NUMERIC = {"http_status", "pr_number"}  # numeric fields used to group by
RED, AMBER, GREEN = "#E7664C", "#D6BF57", "#54B399"


# ---------------------------------------------------------------- building blocks
def col(op, field=None, label=None, **params):
    base = {"label": label or op, "isBucketed": op in ("date_histogram", "terms"), "operationType": op}
    if label:
        base["customLabel"] = True  # show our label, not Kibana's default ("Count of records", "Sum of critical")
    if op == "count":
        base.update(dataType="number", scale="ratio", sourceField="___records___")
    elif op == "date_histogram":
        base.update(dataType="date", scale="interval", sourceField="@timestamp", params={"interval": "auto", "includeEmptyRows": True})
    elif op == "terms":
        base.update(dataType="number" if field in NUMERIC else "string", scale="ordinal", sourceField=field,
                    params={"size": params.get("size", 10), "orderBy": {"type": "column", "columnId": params["order_by"]},
                            "orderDirection": "desc", "otherBucket": True, "missingBucket": False})
    else:  # sum, average, max, unique_count
        base.update(dataType="number", scale="ratio", sourceField=field)
    return base


def lens(oid, title, vis_type, columns: dict, visualization: dict, query: str = ""):
    layer = {"columns": columns, "columnOrder": list(columns), "incompleteColumns": {}}
    return {
        "type": "lens", "id": oid,
        "attributes": {
            "title": title, "description": "", "visualizationType": vis_type,
            "state": {"datasourceStates": {"formBased": {"layers": {"l1": layer}}}, "visualization": visualization,
                      "query": {"query": query, "language": "kuery"}, "filters": [], "adHocDataViews": {}, "internalReferences": []},
        },
        "references": [{"type": "index-pattern", "id": DV, "name": "indexpattern-datasource-layer-l1"}],
    }


def xy(accessors, x="x", split=None, series="bar_stacked"):
    layer = {"layerId": "l1", "layerType": "data", "seriesType": series, "xAccessor": x, "accessors": accessors}
    if split:
        layer["splitAccessor"] = split
    return {"legend": {"isVisible": True, "position": "right"}, "valueLabels": "hide", "preferredSeriesType": series,
            "layers": [layer]}


def number(oid, title, query, op="count", field=None, color=None):
    """One big number. op: count / sum / average / max / unique_count."""
    vis = {"layerId": "l1", "layerType": "data", "metricAccessor": "c"}
    if color:
        vis["color"] = color
    return lens(oid, title, "lnsMetric", {"c": col(op, field, title)}, vis, query)


def over_time(oid, title, query, split=None, metric=("count", None, "Events"), series="bar_stacked", size=10):
    cols = {"x": col("date_histogram", label="@timestamp")}
    if split:
        cols["s"] = col("terms", split[0], split[1], order_by="c", size=size)
    cols["c"] = col(metric[0], metric[1], metric[2])
    return lens(oid, title, "lnsXY", cols, xy(["c"], split="s" if split else None, series=series), query)


def bars(oid, title, query, field, label, metric=("count", None, "Events"), split=None, size=10):
    """Horizontal bars: one bar per value of `field`."""
    cols = {"x": col("terms", field, label, order_by="c", size=size)}
    if split:
        cols["s"] = col("terms", split[0], split[1], order_by="c", size=5)
    cols["c"] = col(metric[0], metric[1], metric[2])
    return lens(oid, title, "lnsXY", cols,
                xy(["c"], split="s" if split else None, series="bar_horizontal_stacked" if split else "bar_horizontal"), query)


def donut(oid, title, query, field, label, metric=("count", None, "Events"), size=8):
    cols = {"g": col("terms", field, label, order_by="c", size=size), "c": col(metric[0], metric[1], metric[2])}
    vis = {"shape": "donut", "layers": [{"layerId": "l1", "layerType": "data", "primaryGroups": ["g"], "metrics": ["c"],
                                         "numberDisplay": "percent", "categoryDisplay": "default", "legendDisplay": "show",
                                         "nestedLegend": False}]}
    return lens(oid, title, "lnsPie", cols, vis, query)


def table(oid, title, query, field, label, metrics, size=20):
    """Table: one row per value of `field`; metrics = [(op, field, label), ...] (first one sorts the rows)."""
    cols = {"g": col("terms", field, label, order_by="m0", size=size)}
    for i, (op, f, lab) in enumerate(metrics):
        cols[f"m{i}"] = col(op, f, lab)
    vis = {"layerId": "l1", "layerType": "data", "columns": [{"columnId": c, "isTransposed": False} for c in cols]}
    return lens(oid, title, "lnsDatatable", cols, vis, query)


def search(oid, title, query, columns):
    source = {"query": {"query": query, "language": "kuery"}, "filter": [],
              "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
    return {"type": "search", "id": oid,
            "attributes": {"title": title, "description": "", "columns": columns, "sort": [["@timestamp", "desc"]],
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(source)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV}]}


def rows(*lines):
    """Layout from rows of (object, width, height); widths of one row add up to 48 (Kibana's grid)."""
    out, y = [], 0
    for line in lines:
        x = 0
        for obj, w, h in line:
            out.append((obj, x, y, w, h))
            x += w
        y += max(h for _, _, h in line)
    return out


# ---------------------------------------------------------------- queries used more than once
SCAN = 'metric : "scan_finished"'
FAILED_SCAN = 'metric : "scan_failed"'
AGENT = 'metric : "agent_completed"'
TOOL = 'metric : "mcp_tool_call"'
LLM = 'metric : "llm_call"'
HTTP = 'metric : "http_request"'
GATE = 'metric : "gate_decision"'
ERRORS = 'level : ("ERROR" or "CRITICAL")'
PROBLEMS = 'level : ("WARNING" or "ERROR" or "CRITICAL")'
SEV = [("sum", "critical", "critical"), ("sum", "major", "major"), ("sum", "minor", "minor"), ("sum", "info", "info")]

# every object an earlier version of this file created (dashboards, charts, searches)
OLD_OBJECTS = [["dashboard", "cg-kb-ai"],
    ["dashboard", "cg-kb-api"],
    ["dashboard", "cg-kb-errors"],
    ["dashboard", "cg-kb-guardrails"],
    ["dashboard", "cg-kb-logs"],
    ["dashboard", "cg-kb-prgate"],
    ["dashboard", "cg-kb-quality"],
    ["dashboard", "cg-kb-scans"],
    ["dashboard", "codeguardian-agents-dashboard"],
    ["dashboard", "codeguardian-dashboard"],
    ["lens", "cg-ag-activity"],
    ["lens", "cg-ag-completed"],
    ["lens", "cg-ag-failures"],
    ["lens", "cg-ag-github-errors"],
    ["lens", "cg-ag-servers"],
    ["lens", "cg-ag-time"],
    ["lens", "cg-ag-timeline"],
    ["lens", "cg-ag-tool-failures"],
    ["lens", "cg-ag-tool-time"],
    ["lens", "cg-ag-tools"],
    ["lens", "cg-ai-avg"],
    ["lens", "cg-ai-by-agent"],
    ["lens", "cg-ai-calls"],
    ["lens", "cg-ai-errors"],
    ["lens", "cg-ai-failed"],
    ["lens", "cg-ai-per-scan"],
    ["lens", "cg-ai-table"],
    ["lens", "cg-ai-time"],
    ["lens", "cg-ai-tokens"],
    ["lens", "cg-api-5xx"],
    ["lens", "cg-api-avg"],
    ["lens", "cg-api-codes"],
    ["lens", "cg-api-failed"],
    ["lens", "cg-api-requests"],
    ["lens", "cg-api-routes"],
    ["lens", "cg-api-time"],
    ["lens", "cg-avg-duration"],
    ["lens", "cg-er-by-component"],
    ["lens", "cg-er-by-scan"],
    ["lens", "cg-er-errors"],
    ["lens", "cg-er-failed-ops"],
    ["lens", "cg-er-time"],
    ["lens", "cg-er-traced"],
    ["lens", "cg-er-types"],
    ["lens", "cg-er-warnings"],
    ["lens", "cg-errors-count"],
    ["lens", "cg-findings-severity"],
    ["lens", "cg-gate-decisions"],
    ["lens", "cg-gd-budget"],
    ["lens", "cg-gd-critical"],
    ["lens", "cg-gd-critical-repo"],
    ["lens", "cg-gd-cwe"],
    ["lens", "cg-gd-events"],
    ["lens", "cg-gd-overruled"],
    ["lens", "cg-gd-rules"],
    ["lens", "cg-gd-time"],
    ["lens", "cg-lg-component"],
    ["lens", "cg-lg-level"],
    ["lens", "cg-lg-lines"],
    ["lens", "cg-lg-problems"],
    ["lens", "cg-lg-scans"],
    ["lens", "cg-lg-services"],
    ["lens", "cg-logs-component"],
    ["lens", "cg-logs-level"],
    ["lens", "cg-ov-components"],
    ["lens", "cg-ov-critical"],
    ["lens", "cg-ov-decisions"],
    ["lens", "cg-ov-duration"],
    ["lens", "cg-ov-errors"],
    ["lens", "cg-ov-failed"],
    ["lens", "cg-ov-findings"],
    ["lens", "cg-ov-scans"],
    ["lens", "cg-ov-scans-time"],
    ["lens", "cg-ov-severity"],
    ["lens", "cg-pr-blocked"],
    ["lens", "cg-pr-blocking"],
    ["lens", "cg-pr-by-repo"],
    ["lens", "cg-pr-checked"],
    ["lens", "cg-pr-decisions"],
    ["lens", "cg-pr-review-actions"],
    ["lens", "cg-pr-reviews"],
    ["lens", "cg-pr-time"],
    ["lens", "cg-q-candidates"],
    ["lens", "cg-q-checker"],
    ["lens", "cg-q-confirmed"],
    ["lens", "cg-q-defects"],
    ["lens", "cg-q-rebuilds"],
    ["lens", "cg-q-rejected"],
    ["lens", "cg-q-report-status"],
    ["lens", "cg-q-scan-table"],
    ["lens", "cg-q-suppressed"],
    ["lens", "cg-q-val-time"],
    ["lens", "cg-sc-by-repo"],
    ["lens", "cg-sc-candidates"],
    ["lens", "cg-sc-duration"],
    ["lens", "cg-sc-files"],
    ["lens", "cg-sc-final"],
    ["lens", "cg-sc-mode"],
    ["lens", "cg-sc-repos"],
    ["lens", "cg-sc-scan-table"],
    ["lens", "cg-sc-sources"],
    ["lens", "cg-sc-status"],
    ["lens", "cg-scans-count"],
    ["lens", "cg-tokens"],
    ["lens", "cg-validation"],
    ["search", "cg-ag-search-problems"],
    ["search", "cg-api-failures"],
    ["search", "cg-er-list"],
    ["search", "cg-gd-list"],
    ["search", "cg-lg-all"],
    ["search", "cg-ov-recent"],
    ["search", "cg-pr-blocked-list"],
    ["search", "cg-pr-review-list"],
    ["search", "cg-sc-failures"],
    ["search", "cg-search-all"],
    ["search", "cg-search-errors"],
    ["search", "cg-search-scans"]]

objects = []
dashboards = []


def dash(did, title, description, layout, controls=()):
    dashboards.append((did, title, description, layout, controls))


def add(*objs):
    objects.extend(objs)
    return [o["id"] for o in objs]


# ---------------------------------------------------------------- 1. Overview
add(
    number("cg-ov-scans", "Scans finished", SCAN),
    number("cg-ov-failed", "Scans failed", FAILED_SCAN, color=RED),
    number("cg-ov-findings", "Findings reported", SCAN, "sum", "findings"),
    number("cg-ov-critical", "Critical findings", SCAN, "sum", "critical", color=RED),
    number("cg-ov-duration", "Average scan time (s)", SCAN, "average", "duration_seconds"),
    number("cg-ov-errors", "Error log lines", ERRORS, color=RED),
    over_time("cg-ov-scans-time", "Scans over time, by result", 'metric : ("scan_finished" or "scan_failed")',
              split=("metric", "Result")),
    lens("cg-ov-severity", "Findings by severity over time", "lnsXY",
         {"x": col("date_histogram", label="@timestamp"), **{k[1][:2]: col(*k) for k in SEV}},
         xy([k[1][:2] for k in SEV]), SCAN),
    donut("cg-ov-decisions", "PR gate decisions", GATE, "decision", "Decision"),
    over_time("cg-ov-components", "Log lines by component", "", split=("component", "Component"), size=12),
    search("cg-ov-recent", "Latest scans", SCAN,
           ["scan_id", "repo", "mode", "status", "decision", "findings", "critical", "major", "duration_seconds"]),
)

# ---------------------------------------------------------------- 2. Scans and findings
add(
    number("cg-sc-repos", "Repositories scanned", SCAN, "unique_count", "repo"),
    number("cg-sc-files", "Files scanned", 'metric : "scan_group"', "sum", "files"),
    number("cg-sc-candidates", "Candidate findings", SCAN, "sum", "candidates"),
    number("cg-sc-final", "Final findings", SCAN, "sum", "findings"),
    lens("cg-sc-by-repo", "Findings by repository and severity", "lnsXY",
         {"x": col("terms", "repo", "Repository", order_by="cr", size=10), **{k[1][:2]: col(*k) for k in SEV}},
         xy([k[1][:2] for k in SEV], series="bar_horizontal_stacked"), SCAN),
    over_time("cg-sc-duration", "Average scan time (s)", SCAN, metric=("average", "duration_seconds", "Seconds"), series="line"),
    donut("cg-sc-mode", "Scans by type (repo / PR)", SCAN, "mode", "Mode"),
    donut("cg-sc-status", "Scans by status", SCAN, "status", "Status"),
    lens("cg-sc-sources", "Where findings come from (scanner)", "lnsXY",
         {"x": col("date_histogram", label="@timestamp"), "st": col("sum", "static", "static tools"),
          "ll": col("sum", "llm", "AI review"), "me": col("sum", "merged", "after merging duplicates")},
         xy(["st", "ll", "me"], series="bar"), 'metric : "scan_group"'),
    table("cg-sc-scan-table", "Slowest scans", SCAN, "scan_id", "Scan ID",
          [("max", "duration_seconds", "Seconds"), ("sum", "findings", "Findings"), ("sum", "critical", "Critical")], size=15),
    search("cg-sc-failures", "Failed scans and why", FAILED_SCAN, ["scan_id", "repo", "mode", "reason"]),
)

# ---------------------------------------------------------------- 3. Agents and MCP tools
AGENT_TIME = [("count", None, "Runs"), ("average", "duration_ms", "Avg ms"), ("max", "duration_ms", "Max ms")]
add(
    number("cg-ag-completed", "Agent runs completed", AGENT + ' and outcome : "success"'),
    number("cg-ag-failures", "Agent failures", AGENT + ' and outcome : "failure"', color=RED),
    number("cg-ag-tool-failures", "MCP tool failures", TOOL + ' and outcome : "failure"', color=RED),
    number("cg-ag-github-errors", "GitHub API errors", 'metric : "github_api_error"', color=RED),
    bars("cg-ag-activity", "Activity by agent", AGENT, "agent", "Agent", ("count", None, "Runs")),
    table("cg-ag-time", "Agent run time (ms)", AGENT, "agent", "Agent", AGENT_TIME),
    bars("cg-ag-tools", "MCP tool calls by tool", TOOL, "mcp_tool", "MCP tool", ("count", None, "Calls"),
         split=("outcome", "Outcome"), size=15),
    table("cg-ag-tool-time", "MCP tool time (ms)", TOOL, "mcp_tool", "MCP tool", AGENT_TIME),
    donut("cg-ag-servers", "Calls per MCP server", TOOL, "mcp_server", "MCP server"),
    over_time("cg-ag-timeline", "Agent runs over time", AGENT, split=("agent", "Agent")),
    search("cg-ag-search-problems", "Agent failures, MCP tool failures and GitHub API errors",
           '(metric : ("agent_completed" or "mcp_tool_call") and outcome : "failure") or metric : "github_api_error"',
           ["scan_id", "metric", "agent", "mcp_server", "mcp_tool", "error_type", "http_status", "api_path", "repo"]),
)

# ---------------------------------------------------------------- 4. Error investigation
add(
    number("cg-er-errors", "Errors", ERRORS, color=RED),
    number("cg-er-traced", "Error events with a trace ID", ERRORS + " and trace_id : *"),
    number("cg-er-warnings", "Warnings", 'level : "WARNING"', color=AMBER),
    number("cg-er-failed-ops", "Failed operations", 'outcome : "failure"', color=RED),
    donut("cg-er-types", "Exception / error types", PROBLEMS + " and error_type : *", "error_type", "Error type"),
    over_time("cg-er-time", "Errors over time by component", ERRORS, split=("component", "Component")),
    table("cg-er-by-scan", "Scans with the most problems", PROBLEMS, "scan_id", "Scan ID",
          [("count", None, "Warnings + errors")], size=15),
    bars("cg-er-by-component", "Warnings and errors by component", PROBLEMS, "component", "Component",
         split=("level", "Level")),
    search("cg-er-list", "Error and warning lines (open one to see the full message and trace)", PROBLEMS,
           ["level", "component", "scan_id", "trace_id", "error_type", "message"]),
)

# ---------------------------------------------------------------- 5. PR gate and human review
add(
    number("cg-pr-checked", "PRs checked", GATE),
    number("cg-pr-blocked", "PRs blocked", GATE + ' and decision : "block"', color=RED),
    number("cg-pr-blocking", "Blocking findings", GATE, "sum", "blocking", color=AMBER),
    number("cg-pr-reviews", "Human reviews", 'metric : "human_review"'),
    donut("cg-pr-decisions", "Gate decisions", GATE, "decision", "Decision"),
    over_time("cg-pr-time", "Gate decisions over time", GATE, split=("decision", "Decision")),
    donut("cg-pr-review-actions", "Reviewer decisions on blocked PRs", 'metric : "human_review"', "review_action", "Action"),
    bars("cg-pr-by-repo", "PR decisions by repository", SCAN + ' and mode : "pr"', "repo", "Repository",
         split=("decision", "Decision")),
    search("cg-pr-blocked-list", "Blocked PRs", SCAN + ' and mode : "pr" and decision : "block"',
           ["scan_id", "repo", "findings", "critical", "major", "duration_seconds"]),
    search("cg-pr-review-list", "Human review decisions", 'metric : "human_review"',
           ["scan_id", "repo", "pr_number", "review_action", "reviewer", "blocking"]),
)

# ---------------------------------------------------------------- 6. Finding quality
VAL = 'metric : "validation"'
REP = 'metric : "report_validation"'
add(
    number("cg-q-candidates", "Findings checked by the validator", VAL, "sum", "candidates"),
    number("cg-q-confirmed", "Confirmed", VAL, "sum", "validated", color=GREEN),
    number("cg-q-rejected", "Rejected as false positives", VAL, "sum", "rejected", color=AMBER),
    number("cg-q-suppressed", "Suppressed", VAL, "sum", "suppressed"),
    lens("cg-q-val-time", "Validator: confirmed vs rejected", "lnsXY",
         {"x": col("date_histogram", label="@timestamp"), "v": col("sum", "validated", "confirmed"),
          "r": col("sum", "rejected", "rejected"), "s": col("sum", "suppressed", "suppressed")},
         xy(["v", "r", "s"]), VAL),
    donut("cg-q-report-status", "Report checker verdicts", REP, "status", "Verdict"),
    number("cg-q-defects", "Report defects found", REP, "sum", "defects", color=AMBER),
    number("cg-q-rebuilds", "Reports rebuilt", SCAN, "sum", "rebuilds"),
    donut("cg-q-checker", "Report checks by method", REP, "validator", "Checked by"),
    table("cg-q-scan-table", "Rejected findings per scan", SCAN, "scan_id", "Scan ID",
          [("sum", "rejected", "Rejected"), ("sum", "candidates", "Candidates"), ("sum", "findings", "Kept")], size=15),
)

# ---------------------------------------------------------------- 7. AI model usage and cost
add(
    number("cg-ai-calls", "AI model calls", LLM),
    number("cg-ai-tokens", "Tokens used", LLM, "sum", "tokens"),
    number("cg-ai-failed", "Failed AI calls", LLM + ' and outcome : "failure"', color=RED),
    number("cg-ai-avg", "Average AI call time (ms)", LLM, "average", "duration_ms"),
    bars("cg-ai-by-agent", "Tokens by agent", LLM, "agent", "Agent", ("sum", "tokens", "Tokens")),
    over_time("cg-ai-time", "Tokens over time", LLM, split=("agent", "Agent"), metric=("sum", "tokens", "Tokens")),
    table("cg-ai-table", "AI calls by agent", LLM, "agent", "Agent",
          [("count", None, "Calls"), ("sum", "tokens", "Tokens"), ("sum", "prompt_tokens", "Prompt"),
           ("sum", "completion_tokens", "Answer"), ("average", "duration_ms", "Avg ms")]),
    table("cg-ai-per-scan", "Tokens per scan", SCAN, "scan_id", "Scan ID", [("sum", "tokens", "Tokens")], size=15),
    donut("cg-ai-errors", "AI call errors", LLM + ' and outcome : "failure"', "error_type", "Error"),
)

# ---------------------------------------------------------------- 8. API traffic
add(
    number("cg-api-requests", "API requests", HTTP),
    number("cg-api-failed", "Failed requests (4xx / 5xx)", HTTP + ' and outcome : "failure"', color=AMBER),
    number("cg-api-5xx", "Server errors (5xx)", HTTP + " and http_status >= 500", color=RED),
    number("cg-api-avg", "Average response time (ms)", HTTP, "average", "duration_ms"),
    over_time("cg-api-time", "Requests over time, by status code", HTTP, split=("http_status", "Status")),
    donut("cg-api-codes", "Status codes", HTTP, "http_status", "Status"),
    table("cg-api-routes", "Requests by endpoint", HTTP, "route", "Endpoint",
          [("count", None, "Requests"), ("average", "duration_ms", "Avg ms"), ("max", "duration_ms", "Max ms")]),
    search("cg-api-failures", "Failed requests", HTTP + ' and outcome : "failure"',
           ["http_method", "route", "http_status", "duration_ms"]),
)

# ---------------------------------------------------------------- 9. Guardrails and security
GUARD = 'metric : "guardrail"'
add(
    number("cg-gd-events", "Guardrail events", GUARD, color=AMBER),
    number("cg-gd-overruled", "AI not allowed to overrule tools", GUARD + ' and rule : "llm_cannot_overrule_tools"'),
    number("cg-gd-budget", "AI budget limit reached", GUARD + ' and rule : "llm_budget_exhausted"'),
    number("cg-gd-critical", "Critical findings", SCAN, "sum", "critical", color=RED),
    donut("cg-gd-rules", "Guardrails triggered, by rule", GUARD, "rule", "Rule"),
    over_time("cg-gd-time", "Guardrail events over time", GUARD, split=("rule", "Rule")),
    bars("cg-gd-critical-repo", "Critical findings by repository", SCAN, "repo", "Repository", ("sum", "critical", "Critical")),
    bars("cg-gd-cwe", "Findings the AI could not overrule, by CWE", GUARD + ' and rule : "llm_cannot_overrule_tools"',
         "cwe", "CWE"),
    search("cg-gd-list", "Guardrail events", GUARD, ["scan_id", "repo", "rule", "file_path", "cwe"]),
    search("cg-slack-list", "Slack messages sent", 'metric : "slack_notification"',
           ["kind", "outcome", "repo", "scan_id", "http_status", "error_detail"]),
)

# ---------------------------------------------------------------- 10. All logs
add(
    number("cg-lg-lines", "Log lines", ""),
    number("cg-lg-scans", "Scans seen in logs", 'not scan_id : "-"', "unique_count", "scan_id"),
    number("cg-lg-services", "Services writing logs", "", "unique_count", "host"),
    number("cg-lg-problems", "Warnings + errors", PROBLEMS, color=AMBER),
    over_time("cg-lg-level", "Log lines by level", "", split=("level", "Level"), size=5),
    donut("cg-lg-component", "Log lines by component", "", "component", "Component", size=12),
    search("cg-lg-all", "All CodeGuardian logs", "", ["level", "component", "scan_id", "message"]),
)



# ---------------------------------------------------------------- the 4 dashboards
dash("codeguardian-dashboard", "CodeGuardian 1. Overview",
     "Is CodeGuardian healthy? Scans, failures, findings by severity and repository, PR decisions and errors.",
     rows([("cg-ov-scans", 8, 7), ("cg-ov-failed", 8, 7), ("cg-ov-findings", 8, 7), ("cg-ov-critical", 8, 7),
           ("cg-ov-duration", 8, 7), ("cg-ov-errors", 8, 7)],
          [("cg-ov-scans-time", 24, 13), ("cg-ov-severity", 24, 13)],
          [("cg-ov-decisions", 16, 13), ("cg-sc-by-repo", 32, 13)],
          [("cg-ov-recent", 32, 14), ("cg-sc-failures", 16, 14)]),
     controls=[("repo", "Repository"), ("mode", "Mode")])

dash("codeguardian-agents-dashboard", "CodeGuardian 2. Agent and MCP Logs",
     "What each AI agent and MCP tool is doing: runs, time, failures, GitHub errors and AI tokens used.",
     rows([("cg-ag-completed", 12, 7), ("cg-ag-failures", 12, 7), ("cg-ag-tool-failures", 12, 7), ("cg-ag-github-errors", 12, 7)],
          [("cg-ag-activity", 20, 13), ("cg-ag-time", 28, 13)],
          [("cg-ag-tools", 20, 16), ("cg-ag-tool-time", 28, 16)],
          [("cg-ai-by-agent", 16, 12), ("cg-ag-timeline", 32, 12)],
          [("cg-ag-search-problems", 48, 12)]),
     controls=[("agent", "Agent"), ("mcp_tool", "MCP tool"), ("repo", "Repository")])

dash("cg-kb-errors", "CodeGuardian 3. Error Investigation",
     "What went wrong and where: errors by component and type, the scans affected, and the trace ID of each error.",
     rows([("cg-er-errors", 12, 7), ("cg-er-traced", 12, 7), ("cg-er-warnings", 12, 7), ("cg-er-failed-ops", 12, 7)],
          [("cg-er-types", 20, 14), ("cg-er-time", 28, 14)],
          [("cg-er-by-scan", 20, 13), ("cg-er-by-component", 28, 13)],
          [("cg-er-list", 48, 15)]),
     controls=[("trace_id", "Trace ID"), ("scan_id", "Scan ID"), ("level", "Level"), ("repo", "Repository")])

dash("cg-kb-prgate", "CodeGuardian 4. PR Gate, Quality and Safety",
     "Pull-request decisions and human reviews, how false alarms are filtered out, and when the safety rules kicked in.",
     rows([("cg-pr-checked", 12, 7), ("cg-pr-blocked", 12, 7), ("cg-q-rejected", 12, 7), ("cg-gd-events", 12, 7)],
          [("cg-pr-decisions", 16, 13), ("cg-pr-by-repo", 32, 13)],
          [("cg-q-val-time", 32, 13), ("cg-q-report-status", 16, 13)],
          [("cg-pr-blocked-list", 24, 13), ("cg-pr-review-list", 24, 13)],
          [("cg-gd-list", 24, 12), ("cg-slack-list", 24, 12)]),
     controls=[("repo", "Repository"), ("decision", "Decision")])

# ---------------------------------------------------------------- dashboards
def dashboard(did, title, description, layout, controls=()):
    types = {o["id"]: o["type"] for o in objects}
    panels, refs = [], []
    for i, (oid, x, y, w, h) in enumerate(layout, 1):
        pid = f"p{i}"
        panels.append({"type": types[oid], "gridData": {"x": x, "y": y, "w": w, "h": h, "i": pid}, "panelIndex": pid,
                       "embeddableConfig": {"enhancements": {}}, "panelRefName": f"panel_{pid}"})
        refs.append({"name": f"panel_{pid}", "type": types[oid], "id": oid})
    attrs = {"title": title, "description": description,
             "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
             "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 30000},
             "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}
    if controls:  # dropdown filters above the panels (options list controls on the data view)
        cpanels = {}
        for order, (field, label) in enumerate(controls):
            cid = f"{did}-ctl-{field}"
            cpanels[cid] = {"order": order, "width": "medium", "grow": True, "type": "optionsListControl",
                            "explicitInput": {"id": cid, "fieldName": field, "title": label, "selectedOptions": [],
                                              "enhancements": {}}}
            refs.append({"name": f"controlGroup_{cid}:optionsListDataView", "type": "index-pattern", "id": DV})
        attrs["controlGroupInput"] = {
            "chainingSystem": "HIERARCHICAL", "controlStyle": "oneLine", "showApplySelections": False,
            "ignoreParentSettingsJSON": json.dumps({"ignoreFilters": False, "ignoreQuery": False,
                                                    "ignoreTimerange": False, "ignoreValidations": False}),
            "panelsJSON": json.dumps(cpanels)}
    return {"type": "dashboard", "id": did, "attributes": attrs, "references": refs}


used = {oid for d in dashboards for oid, *_ in d[3]}
objects = [o for o in objects if o["id"] in used]
ids = [o["id"] for o in objects]
assert len(ids) == len(set(ids)), "duplicate object id"
for d in dashboards:
    for oid, x, y, w, h in d[3]:
        assert oid in ids, oid
        assert x + w <= 48, (d[1], oid)
objects += [dashboard(*d) for d in dashboards]

# Tell Kibana these objects are already in the 8.x format, so it does not run the 7.x upgrade steps on them
# (those expect the old Lens layout and fail with "Cannot read properties of undefined (reading 'currentIndexPatternId')").
for o in objects:
    o["coreMigrationVersion"] = "8.8.0"
    if o["type"] == "lens":
        o["typeMigrationVersion"] = "8.9.0"

# objects from the earlier 10-dashboard version, removed from Kibana by import-dashboard.ps1
keep = set(ids) | {d[0] for d in dashboards}
retired = sorted({(t, i) for t, i in OLD_OBJECTS if i not in keep})
OUT.with_name("retired-objects.txt").write_text("\n".join(f"{t} {i}" for t, i in retired) + "\n", encoding="utf-8")
OUT.write_text("\n".join(json.dumps(o) for o in objects) + "\n", encoding="utf-8")
print(f"wrote {OUT.name}: {len(objects)} objects, {len(dashboards)} dashboards; {len(retired)} old objects to remove")
