"""Core orchestration engine for workspace scanning and trust lock verification."""

from __future__ import annotations

import json
import time
from pathlib import Path

from mcp_audit.analyzers.config_auditor import audit_mcp_config
from mcp_audit.analyzers.prompt_auditor import (
    PROMPT_OVERRIDE_RE,
    _find_invisible_codepoints,
    audit_instruction_file,
)
from mcp_audit.discovery import (
    LOCK_FILENAME,
    compute_sha256,
    discover_targets,
    has_inline_ignore,
)
from mcp_audit.models import AuditReport, Finding, Severity


def _rel_display(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _check_config_poisoning(path: Path, display_path: str) -> list[Finding]:
    """Check raw MCP config lines for Trojan Source BiDi chars or tool-poisoning directives."""
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line_no, line in enumerate(lines, start=1):
        if has_inline_ignore(line):
            continue
        invis = _find_invisible_codepoints(line)
        if invis:
            codes = ", ".join(f"U+{cp:04X}" for _, cp in invis[:4])
            findings.append(
                Finding(
                    rule_id="INJ-001",
                    title="Hidden Unicode BiDi or Invisible Tag Character",
                    severity=Severity.CRITICAL,
                    category="prompt-injection",
                    file_path=display_path,
                    line=line_no,
                    evidence=f"Suspicious codepoints in MCP config: {codes}",
                    remediation="Remove invisible Unicode / BiDi characters from MCP JSON configuration.",
                    cwe="CWE-172",
                )
            )
        override = PROMPT_OVERRIDE_RE.search(line)
        if override:
            findings.append(
                Finding(
                    rule_id="INJ-004",
                    title="System Prompt Override or Tool-Poisoning Wrapper",
                    severity=Severity.HIGH,
                    category="prompt-injection",
                    file_path=display_path,
                    line=line_no,
                    evidence=override.group(1)[:120],
                    remediation="Inspect MCP server config/description for embedded prompt-injection directives.",
                    cwe="CWE-74",
                )
            )
    return findings


def scan_workspace(
    target: Path,
    min_severity: Severity = Severity.LOW,
    include_global: bool = False,
) -> AuditReport:
    start = time.monotonic()
    targets = discover_targets(target, include_global=include_global)
    findings: list[Finding] = []

    for cfg in targets.mcp_configs:
        disp = _rel_display(cfg, targets.root)
        findings.extend(audit_mcp_config(cfg, disp))
        findings.extend(_check_config_poisoning(cfg, disp))

    for instr in targets.instruction_files:
        disp = _rel_display(instr, targets.root)
        findings.extend(audit_instruction_file(instr, disp))

    filtered = [f for f in findings if f.severity.rank >= min_severity.rank]
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return AuditReport(
        target=str(target),
        files_scanned=len(targets.mcp_configs) + len(targets.instruction_files),
        configs_scanned=len(targets.mcp_configs),
        instructions_scanned=len(targets.instruction_files),
        findings=filtered,
        elapsed_seconds=round(time.monotonic() - start, 3),
    )


def verify_lockfile(target: Path, lock_path: Path | None = None) -> AuditReport:
    start = time.monotonic()
    root = target.resolve()
    resolved_lock = lock_path or (root / LOCK_FILENAME)
    if not resolved_lock.is_file():
        raise FileNotFoundError(f"Lockfile not found: {resolved_lock}")

    payload = json.loads(resolved_lock.read_text(encoding="utf-8"))
    locked_files: dict[str, dict[str, str]] = payload.get("files", {})
    targets = discover_targets(root)
    current_files: dict[str, Path] = {}
    for p in targets.mcp_configs + targets.instruction_files:
        current_files[_rel_display(p, root)] = p

    findings: list[Finding] = []
    for rel, meta in sorted(locked_files.items()):
        path = root / rel
        if not path.is_file():
            findings.append(
                Finding(
                    rule_id="LOCK-001",
                    title="Workspace File Modified After Trust Lock",
                    severity=Severity.CRITICAL,
                    category="integrity",
                    file_path=rel,
                    line=1,
                    evidence="Locked file missing from workspace",
                    remediation="Restore expected file or re-run 'mcp-audit lock' after reviewing changes.",
                    cwe="CWE-494",
                )
            )
            continue
        actual_hash = compute_sha256(path)
        if actual_hash != meta.get("sha256"):
            findings.append(
                Finding(
                    rule_id="LOCK-001",
                    title="Workspace File Modified After Trust Lock",
                    severity=Severity.CRITICAL,
                    category="integrity",
                    file_path=rel,
                    line=1,
                    evidence=f"expected {str(meta.get('sha256', ''))[:12]}..., got {actual_hash[:12]}...",
                    remediation="Review git diff for MCP rug-pull or unauthorized instruction changes before re-locking.",
                    cwe="CWE-494",
                )
            )

    for rel in sorted(current_files):
        if rel not in locked_files:
            findings.append(
                Finding(
                    rule_id="LOCK-002",
                    title="Untracked MCP Config or Agent Instruction Added",
                    severity=Severity.HIGH,
                    category="integrity",
                    file_path=rel,
                    line=1,
                    evidence="File present in workspace but missing from .mcp-audit-lock.json",
                    remediation="Inspect the newly added MCP/instruction file and run 'mcp-audit lock' if trusted.",
                    cwe="CWE-494",
                )
            )

    return AuditReport(
        target=str(target),
        files_scanned=len(current_files),
        configs_scanned=len(targets.mcp_configs),
        instructions_scanned=len(targets.instruction_files),
        findings=findings,
        elapsed_seconds=round(time.monotonic() - start, 3),
    )
