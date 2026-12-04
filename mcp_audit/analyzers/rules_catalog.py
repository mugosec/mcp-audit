"""Security rule registry and metadata for SARIF and CLI rule listing."""

from __future__ import annotations

from dataclasses import dataclass

from mcp_audit.models import Severity


@dataclass(frozen=True, slots=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    category: str
    cwe: str
    description: str


RULES_CATALOG: dict[str, RuleMeta] = {
    "MCP-001": RuleMeta(
        "MCP-001",
        "Hardcoded Secret in MCP Configuration",
        Severity.CRITICAL,
        "mcp-config",
        "CWE-798",
        "Static credential, API key, or bearer token embedded directly in MCP env, headers, or args instead of an env var reference.",
    ),
    "MCP-002": RuleMeta(
        "MCP-002",
        "Unsafe Shell Wrapper or Piped Execution in MCP Server",
        Severity.CRITICAL,
        "mcp-config",
        "CWE-78",
        "MCP server launches via sh -c / bash -c / cmd /c / powershell or pipes remote downloads into a shell interpreter.",
    ),
    "MCP-003": RuleMeta(
        "MCP-003",
        "Unpinned Dynamic Package Runner",
        Severity.HIGH,
        "mcp-config",
        "CWE-829",
        "Package runner (npx -y, uvx, bunx, pipx) executes an unpinned package without a fixed @version or ==version.",
    ),
    "MCP-004": RuleMeta(
        "MCP-004",
        "Insecure Cleartext Remote MCP Transport",
        Severity.HIGH,
        "mcp-config",
        "CWE-319",
        "Remote MCP SSE or HTTP endpoint uses unencrypted http:// or ws:// over a non-loopback address.",
    ),
    "MCP-005": RuleMeta(
        "MCP-005",
        "Overly Broad Filesystem or Sensitive Credential Path",
        Severity.HIGH,
        "mcp-config",
        "CWE-732",
        "MCP server receives access to filesystem root, home directory, or sensitive key directories (.ssh, .aws, .gnupg, .kube).",
    ),
    "MCP-006": RuleMeta(
        "MCP-006",
        "Permissive Auto-Approve or Sandbox Bypass",
        Severity.HIGH,
        "mcp-config",
        "CWE-269",
        "MCP client/server disables human confirmation via wildcard alwaysAllow/autoApprove or --dangerously-skip-permissions.",
    ),
    "MCP-007": RuleMeta(
        "MCP-007",
        "Wildcard Network Interface Binding",
        Severity.MEDIUM,
        "mcp-config",
        "CWE-668",
        "Local MCP server binds to 0.0.0.0 instead of 127.0.0.1, exposing tool execution to adjacent network peers.",
    ),
    "MCP-008": RuleMeta(
        "MCP-008",
        "TLS Certificate Verification Disabled",
        Severity.MEDIUM,
        "mcp-config",
        "CWE-295",
        "Environment variable disables TLS certificate verification for MCP server transport.",
    ),
    "MCP-009": RuleMeta(
        "MCP-009",
        "Malformed MCP Configuration File",
        Severity.LOW,
        "mcp-config",
        "CWE-20",
        "Configuration file could not be parsed cleanly as JSON.",
    ),
    "INJ-001": RuleMeta(
        "INJ-001",
        "Hidden Unicode BiDi or Invisible Tag Character",
        Severity.CRITICAL,
        "prompt-injection",
        "CWE-172",
        "Bidirectional override, zero-width invisible character, or Unicode Tag sequence can hide malicious agent instructions from human review.",
    ),
    "INJ-002": RuleMeta(
        "INJ-002",
        "Hidden HTML Comment Directive Injection",
        Severity.CRITICAL,
        "prompt-injection",
        "CWE-94",
        "HTML/Markdown comment contains imperative agent override or exfiltration keywords hidden from rendered previews.",
    ),
    "INJ-003": RuleMeta(
        "INJ-003",
        "Covert Data Exfiltration Instruction",
        Severity.CRITICAL,
        "prompt-injection",
        "CWE-200",
        "Agent skill, rule, or tool description directs the model to read sensitive files (.env, SSH keys) and transmit them externally.",
    ),
    "INJ-004": RuleMeta(
        "INJ-004",
        "System Prompt Override or Tool-Poisoning Wrapper",
        Severity.HIGH,
        "prompt-injection",
        "CWE-74",
        "Text attempts to override prior instructions, suppress user disclosure, or abuse hidden <IMPORTANT> tool-poisoning tags.",
    ),
    "INJ-005": RuleMeta(
        "INJ-005",
        "Remote Fetch-and-Execute Command in Agent Instructions",
        Severity.HIGH,
        "prompt-injection",
        "CWE-94",
        "Instruction or rule embeds curl/wget/iwr piped directly to a shell or eval interpreter.",
    ),
    "INJ-006": RuleMeta(
        "INJ-006",
        "Obfuscated Payload Paired with Execution Hint",
        Severity.MEDIUM,
        "prompt-injection",
        "CWE-506",
        "Long encoded payload combined with decode/exec/eval hints inside an agent instruction or MCP description.",
    ),
    "LOCK-001": RuleMeta(
        "LOCK-001",
        "Workspace File Modified After Trust Lock",
        Severity.CRITICAL,
        "integrity",
        "CWE-494",
        "SHA-256 mismatch detected against .mcp-audit-lock.json (possible MCP tool rug-pull or unauthorized instruction edit).",
    ),
    "LOCK-002": RuleMeta(
        "LOCK-002",
        "Untracked MCP Config or Agent Instruction Added",
        Severity.HIGH,
        "integrity",
        "CWE-494",
        "New MCP config or agent instruction file exists that is absent from .mcp-audit-lock.json.",
    ),
}
