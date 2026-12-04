"""Data models for mcp-audit findings and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    category: str
    file_path: str
    line: int
    evidence: str
    remediation: str
    cwe: str = ""
    server_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "server_name": self.server_name,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


@dataclass(slots=True)
class AuditReport:
    target: str
    files_scanned: int = 0
    configs_scanned: int = 0
    instructions_scanned: int = 0
    findings: list[Finding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
