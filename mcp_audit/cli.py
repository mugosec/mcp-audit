"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mcp_audit import __version__
from mcp_audit.analyzers.rules_catalog import RULES_CATALOG
from mcp_audit.discovery import create_lockfile, discover_targets
from mcp_audit.engine import scan_workspace, verify_lockfile
from mcp_audit.models import AuditReport, Severity
from mcp_audit.output import emit_report


def _exit_code(report: AuditReport, fail_on: str) -> int:
    if fail_on == "NONE":
        return 0
    threshold = Severity(fail_on)
    return 1 if any(f.severity.rank >= threshold.rank for f in report.findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Zero-dependency security auditor for AI coding workspaces, MCP server configs, and agent skills.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-audit {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Audit MCP configs, agent instructions, and SKILL.md files")
    scan_p.add_argument("path", nargs="?", default=".", help="Workspace directory or file to audit (default: .)")
    scan_p.add_argument("--format", choices=("terminal", "json", "sarif"), default="terminal")
    scan_p.add_argument(
        "--severity",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"),
        default="LOW",
        help="Minimum finding severity to display",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="LOW",
        help="Minimum finding severity that exits with status 1 (default: LOW)",
    )
    scan_p.add_argument("--global", dest="include_global", action="store_true", help="Also scan user-global MCP configs")
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    lock_p = sub.add_parser("lock", help="Create .mcp-audit-lock.json SHA-256 baseline to detect MCP rug-pulls")
    lock_p.add_argument("path", nargs="?", default=".", help="Workspace directory to lock (default: .)")

    verify_p = sub.add_parser("verify", help="Verify workspace MCP configs and instructions against .mcp-audit-lock.json")
    verify_p.add_argument("path", nargs="?", default=".", help="Workspace directory to verify (default: .)")
    verify_p.add_argument("--format", choices=("terminal", "json", "sarif"), default="terminal")
    verify_p.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    sub.add_parser("rules", help="List all built-in security rules")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        print(f"mcp-audit v{__version__} built-in rules ({len(RULES_CATALOG)} rules):\n")
        for rid, meta in RULES_CATALOG.items():
            print(f"  {rid:<8} [{meta.severity.value:<8}] {meta.cwe:<8} {meta.title}")
        return 0

    if args.command == "lock":
        target = Path(args.path).resolve()
        targets = discover_targets(target)
        lock_file = create_lockfile(target if target.is_dir() else target.parent, targets)
        total = len(targets.mcp_configs) + len(targets.instruction_files)
        print(f"Wrote {lock_file} ({total} files locked: {len(targets.mcp_configs)} configs, {len(targets.instruction_files)} instructions)")
        return 0

    if args.command == "verify":
        target = Path(args.path)
        try:
            report = verify_lockfile(target)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        emit_report(report, fmt=args.format, no_color=args.no_color)
        return _exit_code(report, "LOW")

    if args.command == "scan":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path does not exist: {target}", file=sys.stderr)
            return 2
        report = scan_workspace(
            target,
            min_severity=Severity(args.severity),
            include_global=args.include_global,
        )
        emit_report(report, fmt=args.format, no_color=args.no_color)
        return _exit_code(report, args.fail_on)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
