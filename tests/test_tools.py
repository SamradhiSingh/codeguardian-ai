import pytest

from common.findings import mask_secret, merge_findings
from mcp_servers.analysis_mcp import server as analysis
from mcp_servers.repo_mcp import server as repo


@pytest.fixture(scope="module")
def demo():
    return repo.prepare_repo("demo")["repo_id"]


def test_path_traversal_rejected(demo):
    for bad in ["../../etc/passwd", "/etc/passwd", "shopapp/../../x"]:
        with pytest.raises(ValueError):
            repo.read_file(demo, bad)
    with pytest.raises(ValueError):
        repo.list_files("../outside")


def test_read_file_has_line_numbers(demo):
    text = repo.read_file(demo, "shopapp/db.py", 14, 14)
    assert text.startswith("14: ") and "SELECT" in text


def test_analysis_output_is_finding_json(demo):
    from common.models import Finding

    res = analysis.run_all_analysers(demo, ["shopapp/db.py", "shopapp/config.py"])
    assert res["status"]["builtin-rules"] == "ok"
    models = [Finding.model_validate(x) for x in res["findings"]]
    assert any(m.cwe == "CWE-89" for m in models) and any(m.cwe == "CWE-798" for m in models)


def test_bandit_output_maps_to_findings(demo):
    res = analysis.run_bandit(demo, ["shopapp/utils.py"])
    if res["status"] == "not installed":
        pytest.skip("bandit not installed")
    assert any(x["rule_id"] == "bandit:B602" and x["severity"] == "critical" for x in res["findings"])


def test_safe_code_has_no_vulnerabilities(demo):
    res = analysis.run_all_analysers(demo, ["shopapp/safe_helpers.py"])
    assert not [x for x in res["findings"] if x["category"] == "vulnerability"]


def test_merge_combines_tools_but_keeps_distinct_issues():
    a = {"file_path": "a.py", "start_line": 5, "end_line": 5, "category": "vulnerability", "severity": "major", "title": "SQL", "cwe": "CWE-89", "source": "bandit", "rule_id": "b"}
    b = {**a, "severity": "critical", "source": "builtin", "rule_id": "c"}
    c = {**a, "start_line": 6, "end_line": 6, "cwe": "CWE-1395", "source": "builtin", "rule_id": "d", "title": "dep"}
    merged = merge_findings([a, b, c])
    assert len(merged) == 2
    sql = next(m for m in merged if m["cwe"] == "CWE-89")
    assert sql["severity"] == "critical" and set(sql["sources"]) == {"bandit", "builtin"}


def test_secrets_are_masked():
    assert mask_secret('KEY = "AKIAIOSFODNN7EXAMPLE"') == 'KEY = "AKIA********"'
