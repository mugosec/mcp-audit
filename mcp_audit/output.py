"""Terminal, JSON, and SARIF v2.1.0 formatters for mcp-audit."""

from __future__ import annotations

import json
import sys

from mcp_audit import __version__
from mcp_audit.analyzers.rules_catalog import RULES_CATALOG
from mcp_audit.models import AuditReport, Severity

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[91m",
    "yellow": "\033[93m",
    "cyan": "\033[96m",
    "green": "\033[92m",
    "magenta": "\033[95m",
}

BANNER = r"""
  _ __ ___   ___ _ __        __ _ _   _  __| (_) |_
 | '_ ` _ \ / __| '_ \ ____ / _` | | | |/ _` | | __|
 | | | | | | (__| |_) |____| (_| | |_| | (_| | | |_
 |_| |_| |_|\___| .__/      \__,_|\__,_|\__,_|_|\__|
                |_|
"""


def _sev_color(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "red",
        Severity.HIGH: "magenta",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }[severity]


def format_terminal(report: AuditReport, use_color: bool = True) -> str:
    def c(code: str, text: str) -> str:
        if not use_color:
            return text
        return f"{ANSI.get(code, '')}{text}{ANSI['reset']}"

    lines: list[str] = []
    lines.append(c("cyan", BANNER.strip("\n")))
    lines.append(c("dim", f"  mcp-audit v{__version__} · mugosec · github.com/mugosec/mcp-audit\n"))
    lines.append(f"  Target        : {report.target}")
    lines.append(
        f"  Audited files : {report.files_scanned} "
        f"({report.configs_scanned} MCP configs, {report.instructions_scanned} agent rules/skills)"
    )
    lines.append("")

    if not report.findings:
        lines.append(c("green", "  [PASS] 0 security findings detected."))
        lines.append(c("dim", f"  Completed in {report.elapsed_seconds:.3f}s"))
        return "\n".join(lines)

    for f in report.findings:
        sev_badge = c(_sev_color(f.severity), f"[{f.severity.value}]")
        loc = f"{f.file_path}:{f.line}"
        srv = f" (server: {f.server_name})" if f.server_name else ""
        cwe = f" [{f.cwe}]" if f.cwe else ""
        lines.append(f"  {sev_badge} {c('bold', f.rule_id)} {f.title}{cwe}")
        lines.append(f"    Location    : {loc}{srv}")
        lines.append(f"    Evidence    : {f.evidence}")
        lines.append(f"    Remediation : {f.remediation}")
        lines.append("")

    counts = report.counts_by_severity()
    summary_parts = [f"{k}={counts[k]}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[k]]
    lines.append("  " + "-" * 58)
    lines.append(f"  Findings: {len(report.findings)} ({', '.join(summary_parts)}) in {report.elapsed_seconds:.3f}s")
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    payload = {
        "tool": "mcp-audit",
        "version": __version__,
        "target": report.target,
        "files_scanned": report.files_scanned,
        "configs_scanned": report.configs_scanned,
        "instructions_scanned": report.instructions_scanned,
        "elapsed_seconds": report.elapsed_seconds,
        "counts": report.counts_by_severity(),
        "findings": [f.to_dict() for f in report.findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(report: AuditReport) -> str:
    used_rule_ids = sorted({f.rule_id for f in report.findings})
    rules_payload = []
    for rid in used_rule_ids:
        meta = RULES_CATALOG.get(rid)
        if meta:
            rules_payload.append(
                {
                    "id": meta.rule_id,
                    "name": meta.title,
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": meta.description},
                    "defaultConfiguration": {"level": meta.severity.sarif_level},
                    "properties": {
                        "category": meta.category,
                        "cwe": meta.cwe,
                        "severity": meta.severity.value,
                    },
                }
            )
        else:
            rules_payload.append({"id": rid, "name": rid})

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.title}: {f.evidence}. {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category,
                    "server_name": f.server_name,
                    "cwe": f.cwe,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/mugosec/mcp-audit",
                        "rules": rules_payload,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def emit_report(report: AuditReport, fmt: str = "terminal", no_color: bool = False) -> None:
    if fmt == "json":
        print(format_json(report))
    elif fmt == "sarif":
        print(format_sarif(report))
    else:
        use_color = (not no_color) and sys.stdout.isatty()
        print(format_terminal(report, use_color=use_color))
