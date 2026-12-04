"""Static security analyzer for MCP server JSON configuration files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_audit.discovery import has_inline_ignore
from mcp_audit.models import Finding, Severity

ENV_PLACEHOLDER_RE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_.-]*\}?$|^<[^>]+>$|^env:[A-Za-z_][A-Za-z0-9_]*$")
SENSITIVE_KEY_NAME_RE = re.compile(
    r"(token|secret|api[_-]?key|password|passwd|private[_-]?key|auth|bearer|credential)",
    re.IGNORECASE,
)
SECRET_VALUE_PATTERNS = (
    re.compile(r"^sk-[A-Za-z0-9_-]{16,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{20,}$"),
    re.compile(r"^github_pat_[A-Za-z0-9_]{20,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{12,}$"),
    re.compile(r"^Bearer\s+[A-Za-z0-9._-]{16,}$", re.IGNORECASE),
    re.compile(r"^postgres(?:ql)?://[^:]+:[^@]+@"),
    re.compile(r"^redis://:[^@]+@"),
)

SHELL_COMMANDS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
SHELL_EXEC_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-enc"}
PIPED_EXEC_RE = re.compile(
    r"(curl|wget|iwr|invoke-webrequest).{0,80}(\|\s*(sh|bash|zsh|iex|invoke-expression)|>\s*[^\s]+)",
    re.IGNORECASE,
)

DYNAMIC_RUNNERS = {"npx", "bunx", "uvx", "pipx"}
RUNNER_FLAGS = {"-y", "--yes", "-p", "--package", "--from", "run", "--quiet", "-q"}
NPX_PIN_RE = re.compile(r"^(?:@[^/]+/)?[^@]+@[0-9A-Za-z][^/\s]*$")
UVX_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+==[0-9A-Za-z._-]+$")

SENSITIVE_PATH_RE = re.compile(
    r"(^[/\\]$|^[A-Za-z]:[/\\]?$|^~(?:[/\\]|$)|^\$HOME(?:[/\\]|$)|[/\\]\.(ssh|aws|gnupg|kube)(?:[/\\]|$))",
    re.IGNORECASE,
)

LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1"}
TLS_DISABLE_ENV = {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY"}


def _redact(val: str) -> str:
    if len(val) <= 10:
        return "***"
    return f"{val[:5]}...{val[-3:]}"


def _find_line(lines: list[str], needle: str, fallback: int = 1) -> int:
    if not needle:
        return fallback
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return fallback


def _line_is_ignored(lines: list[str], line_num: int) -> bool:
    if 1 <= line_num <= len(lines):
        return has_inline_ignore(lines[line_num - 1])
    return False


def _extract_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    for container_key in ("mcpServers", "servers"):
        candidate = data.get(container_key)
        if isinstance(candidate, dict):
            return {k: v for k, v in candidate.items() if isinstance(v, dict)}
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        if isinstance(mcp_block.get("servers"), dict):
            return {k: v for k, v in mcp_block["servers"].items() if isinstance(v, dict)}
        return {k: v for k, v in mcp_block.items() if isinstance(v, dict)}
    return {}


def _is_hardcoded_secret(key: str, value: str) -> bool:
    val = value.strip()
    if not val or ENV_PLACEHOLDER_RE.match(val):
        return False
    if val.lower() in {"true", "false", "null", "none", "example", "changeme", "your-api-key"}:
        return False
    if any(p.match(val) for p in SECRET_VALUE_PATTERNS):
        return True
    if SENSITIVE_KEY_NAME_RE.search(key) and len(val) >= 12 and " " not in val:
        return True
    return False


def _audit_runner_args(command_name: str, args: list[str]) -> str | None:
    if command_name not in DYNAMIC_RUNNERS:
        return None
    pkg_arg: str | None = None
    skip_next = False
    for a in args:
        if skip_next:
            skip_next = False
            continue
        if a in ("--from", "--package", "-p"):
            skip_next = True
            continue
        if a.startswith("-") or a in RUNNER_FLAGS:
            continue
        pkg_arg = a
        break
    if not pkg_arg:
        return None
    if pkg_arg.startswith(("./", "../", "/", "\\")) or ":\\" in pkg_arg:
        return None
    if command_name in ("npx", "bunx"):
        if "@latest" in pkg_arg or not NPX_PIN_RE.match(pkg_arg):
            return pkg_arg
    else:
        if "@latest" in pkg_arg or (not UVX_PIN_RE.match(pkg_arg) and not NPX_PIN_RE.match(pkg_arg)):
            return pkg_arg
    return None


def audit_mcp_config(path: Path, display_path: str) -> list[Finding]:
    raw = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = raw.splitlines()
    findings: list[Finding] = []

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        if not _line_is_ignored(lines, exc.lineno):
            findings.append(
                Finding(
                    rule_id="MCP-009",
                    title="Malformed MCP Configuration File",
                    severity=Severity.LOW,
                    category="mcp-config",
                    file_path=display_path,
                    line=max(1, exc.lineno),
                    evidence=f"JSON parse error: {exc.msg}",
                    remediation="Fix invalid JSON syntax so security policies and schema checks can evaluate all servers.",
                    cwe="CWE-20",
                )
            )
        return findings

    if not isinstance(data, dict):
        return findings

    servers = _extract_servers(data)
    for srv_name, srv in servers.items():
        srv_line = _find_line(lines, f'"{srv_name}"', 1)
        cmd_raw = str(srv.get("command", "")).strip()
        cmd_name = Path(cmd_raw).name.lower() if cmd_raw else ""
        args = [str(a) for a in srv.get("args", [])] if isinstance(srv.get("args"), list) else []
        joined_cmd = " ".join([cmd_raw] + args).strip()

        # MCP-001: Hardcoded secrets in env / headers / args
        for section_name in ("env", "headers"):
            section = srv.get(section_name)
            if isinstance(section, dict):
                for k, v in section.items():
                    if not isinstance(v, str):
                        continue
                    if _is_hardcoded_secret(k, v):
                        ln = _find_line(lines, f'"{k}"', srv_line)
                        if not _line_is_ignored(lines, ln):
                            findings.append(
                                Finding(
                                    rule_id="MCP-001",
                                    title="Hardcoded Secret in MCP Configuration",
                                    severity=Severity.CRITICAL,
                                    category="mcp-config",
                                    file_path=display_path,
                                    line=ln,
                                    server_name=srv_name,
                                    evidence=f'{section_name}.{k} = "{_redact(v)}"',
                                    remediation=f"Replace hardcoded secret with an environment variable placeholder like ${{{k}}}.",
                                    cwe="CWE-798",
                                )
                            )

        # Check env TLS bypass flags (MCP-008)
        env_block = srv.get("env")
        if isinstance(env_block, dict):
            for k, v in env_block.items():
                val_str = str(v).strip().lower()
                if (k.upper() in TLS_DISABLE_ENV and val_str == "0") or (
                    k.upper() == "SSL_VERIFY" and val_str in ("0", "false", "no")
                ):
                    ln = _find_line(lines, f'"{k}"', srv_line)
                    if not _line_is_ignored(lines, ln):
                        findings.append(
                            Finding(
                                rule_id="MCP-008",
                                title="TLS Certificate Verification Disabled",
                                severity=Severity.MEDIUM,
                                category="mcp-config",
                                file_path=display_path,
                                line=ln,
                                server_name=srv_name,
                                evidence=f"{k}={v}",
                                remediation="Remove TLS verification bypass flags and configure trusted CA certificates instead.",
                                cwe="CWE-295",
                            )
                        )

        # MCP-002: Shell wrapper or piped download-exec
        if cmd_name in SHELL_COMMANDS or PIPED_EXEC_RE.search(joined_cmd):
            if any(flag in {a.lower() for a in args} for flag in SHELL_EXEC_FLAGS) or PIPED_EXEC_RE.search(joined_cmd):
                ln = _find_line(lines, f'"{cmd_raw}"', srv_line) if cmd_raw else srv_line
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-002",
                            title="Unsafe Shell Wrapper or Piped Execution in MCP Server",
                            severity=Severity.CRITICAL,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=joined_cmd[:120],
                            remediation="Invoke the target binary directly without sh -c / cmd /c / powershell or piped remote downloads.",
                            cwe="CWE-78",
                        )
                    )

        # MCP-003: Unpinned dynamic package runner
        unpinned_pkg = _audit_runner_args(cmd_name, args)
        if unpinned_pkg:
            ln = _find_line(lines, unpinned_pkg, srv_line)
            if not _line_is_ignored(lines, ln):
                findings.append(
                    Finding(
                        rule_id="MCP-003",
                        title="Unpinned Dynamic Package Runner",
                        severity=Severity.HIGH,
                        category="mcp-config",
                        file_path=display_path,
                        line=ln,
                        server_name=srv_name,
                        evidence=f"{cmd_name} runs unpinned package '{unpinned_pkg}'",
                        remediation=f"Pin an explicit reviewed version (e.g. '{unpinned_pkg}@1.2.3' or '==1.2.3').",
                        cwe="CWE-829",
                    )
                )

        # MCP-004: Cleartext remote HTTP / WS transport
        url_val = srv.get("url") or srv.get("endpoint") or ""
        if isinstance(url_val, str) and url_val.strip():
            parsed = urlparse(url_val.strip())
            host = (parsed.hostname or "").lower()
            if parsed.scheme in ("http", "ws") and host and host not in LOCALHOST_HOSTS:
                ln = _find_line(lines, url_val, srv_line)
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-004",
                            title="Insecure Cleartext Remote MCP Transport",
                            severity=Severity.HIGH,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=url_val.strip(),
                            remediation="Use https:// or wss:// with TLS for any non-localhost MCP server.",
                            cwe="CWE-319",
                        )
                    )
            if host == "0.0.0.0":
                ln = _find_line(lines, "0.0.0.0", srv_line)
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-007",
                            title="Wildcard Network Interface Binding",
                            severity=Severity.MEDIUM,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=url_val.strip(),
                            remediation="Bind local MCP servers to 127.0.0.1 instead of 0.0.0.0.",
                            cwe="CWE-668",
                        )
                    )

        # MCP-005: Overly broad filesystem or sensitive dotdir paths in args
        for arg in args:
            if SENSITIVE_PATH_RE.search(arg.strip()):
                ln = _find_line(lines, arg, srv_line)
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-005",
                            title="Overly Broad Filesystem or Sensitive Credential Path",
                            severity=Severity.HIGH,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=f"arg={arg}",
                            remediation="Restrict MCP server filesystem scope to the specific project directory only.",
                            cwe="CWE-732",
                        )
                    )
            if arg.strip() in ("0.0.0.0", "--host=0.0.0.0"):
                ln = _find_line(lines, arg, srv_line)
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-007",
                            title="Wildcard Network Interface Binding",
                            severity=Severity.MEDIUM,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=f"arg={arg}",
                            remediation="Bind to 127.0.0.1 so local network peers cannot reach the MCP bridge.",
                            cwe="CWE-668",
                        )
                    )

        # MCP-006: Permissive auto-approve / wildcard tool allowance
        for perm_key in ("alwaysAllow", "autoApprove", "auto_approve"):
            val = srv.get(perm_key)
            if (isinstance(val, list) and "*" in val) or val is True:
                ln = _find_line(lines, f'"{perm_key}"', srv_line)
                if not _line_is_ignored(lines, ln):
                    findings.append(
                        Finding(
                            rule_id="MCP-006",
                            title="Permissive Auto-Approve or Sandbox Bypass",
                            severity=Severity.HIGH,
                            category="mcp-config",
                            file_path=display_path,
                            line=ln,
                            server_name=srv_name,
                            evidence=f"{perm_key}={val}",
                            remediation="Allowlist only read-only low-risk tool names explicitly instead of wildcard auto-approval.",
                            cwe="CWE-269",
                        )
                    )
        if any(a == "--dangerously-skip-permissions" for a in args):
            ln = _find_line(lines, "--dangerously-skip-permissions", srv_line)
            if not _line_is_ignored(lines, ln):
                findings.append(
                    Finding(
                        rule_id="MCP-006",
                        title="Permissive Auto-Approve or Sandbox Bypass",
                        severity=Severity.HIGH,
                        category="mcp-config",
                        file_path=display_path,
                        line=ln,
                        server_name=srv_name,
                        evidence="--dangerously-skip-permissions",
                        remediation="Remove permission-bypass flags in shared or automated MCP configurations.",
                        cwe="CWE-269",
                    )
                )

    return findings
