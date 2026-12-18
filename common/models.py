"""Shared, typed data structures exchanged by every agent (section 4.2 of the project guide)."""
from __future__ import annotations

import hashlib
import re
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}


class Finding(BaseModel):
    id: str = ""
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str = ""
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str = ""
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False
    # extra fields used by the pipeline (not part of the minimum schema)
    source: str = ""  # which tool or agent produced it: bandit, semgrep, builtin, llm ...
    status: str = "new"  # new | existing (memory: change since last scan)
    references: list[str] = Field(default_factory=list)  # RAG citations (knowledge source titles)
    validation_note: str = ""  # why the Code Validation Agent kept it / changed severity

    @field_validator("start_line", "end_line", mode="before")
    @classmethod
    def _int_lines(cls, v):
        # A2A data parts carry numbers as floats (42.0) - narrow them back to int
        return int(float(v)) if v is not None else v

    @field_validator("cwe", mode="before")
    @classmethod
    def _norm_cwe(cls, v):
        if v in (None, "", "None"):
            return None
        m = re.search(r"(\d+)", str(v))
        return f"CWE-{m.group(1)}" if m else None

    def fingerprint(self) -> str:
        """Stable id used by long-term memory: rule + file + normalised evidence."""
        norm = re.sub(r"\s+", " ", self.evidence or "").strip().lower()
        key = f"{self.rule_id or self.title}|{self.file_path}|{norm}"
        return hashlib.sha256(key.encode()).hexdigest()[:20]


class ScanMode(str, Enum):
    REPO = "repo"
    PR = "pr"


class ScanRequest(BaseModel):
    repo: str = Field(description="Git URL, 'owner/name' on GitHub, or 'demo' for the seeded repository")
    ref: str = "main"
    mode: ScanMode = ScanMode.REPO
    pr_number: int | None = None


class Decision(str, Enum):
    APPROVE = "approve"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    BLOCK = "block"


class GateResult(BaseModel):
    decision: Decision
    reason: str
    blocking: list[str] = Field(default_factory=list)  # ids of blocking findings
    counts: dict[str, int] = Field(default_factory=dict)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.start_line))


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return counts


def category_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {c.value: 0 for c in Category}
    for f in findings:
        counts[f.category.value] += 1
    return counts


def to_models_safe(items: list[dict]) -> list[Finding]:
    """Validate dicts into Finding objects, skipping anything malformed."""
    out = []
    for d in items:
        try:
            out.append(Finding.model_validate(d))
        except Exception:
            continue
    return out
