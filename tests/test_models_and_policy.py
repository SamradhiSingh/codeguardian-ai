import pytest
from pydantic import ValidationError

from common.models import Decision, Finding
from services.pr_gate_agent.agent import decide


def f(sev, cat="vulnerability", fid="CG-0001"):
    return {"id": fid, "category": cat, "severity": sev, "title": "t", "file_path": "a.py", "start_line": 1, "end_line": 1,
            "evidence": "x", "explanation": "e", "suggested_fix": "fix"}


def test_finding_schema_validates_sample_json():
    obj = Finding.model_validate({**f("critical"), "cwe": "89", "start_line": 42.0, "end_line": "47"})
    assert obj.cwe == "CWE-89" and obj.start_line == 42 and obj.end_line == 47


def test_finding_schema_rejects_unknown_severity():
    with pytest.raises(ValidationError):
        Finding.model_validate(f("catastrophic"))


def test_fingerprint_is_stable_and_whitespace_insensitive():
    a = Finding.model_validate({**f("major"), "evidence": "x  =  1", "rule_id": "r"})
    b = Finding.model_validate({**f("major"), "evidence": "x = 1", "rule_id": "r", "start_line": 9, "end_line": 9})
    assert a.fingerprint() == b.fingerprint()


@pytest.mark.parametrize("findings,expected", [
    ([f("critical")], Decision.BLOCK),
    ([f("major", "bug")], Decision.BLOCK),
    ([f("major", "error")], Decision.BLOCK),
    ([f("major", "code_smell")], Decision.APPROVE_WITH_WARNINGS),
    ([f("minor"), f("info", "code_smell", "CG-0002")], Decision.APPROVE_WITH_WARNINGS),
    ([], Decision.APPROVE),
])
def test_gate_policy(findings, expected):
    assert decide(findings).decision == expected


def test_gate_fails_closed_when_scan_failed():
    g = decide([], scan_ok=False, failure_reason="timeout")
    assert g.decision == Decision.BLOCK and "Fail closed" in g.reason
