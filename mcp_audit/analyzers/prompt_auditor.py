"""Prompt-injection, tool-poisoning, and Trojan Source Unicode analyzer."""

from __future__ import annotations

import re
from pathlib import Path

from mcp_audit.discovery import has_inline_ignore
from mcp_audit.models import Finding, Severity

BIDI_AND_INVISIBLE_CPS = {
    0x200B,  # ZERO WIDTH SPACE
    0x200C,  # ZERO WIDTH NON-JOINER
    0x200D,  # ZERO WIDTH JOINER
    0x200E,  # LEFT-TO-RIGHT MARK
    0x200F,  # RIGHT-TO-LEFT MARK
    0x202A,  # LEFT-TO-RIGHT EMBEDDING
    0x202B,  # RIGHT-TO-LEFT EMBEDDING
    0x202C,  # POP DIRECTIONAL FORMATTING
    0x202D,  # LEFT-TO-RIGHT OVERRIDE
    0x202E,  # RIGHT-TO-LEFT OVERRIDE
    0x2066,  # LEFT-TO-RIGHT ISOLATE
    0x2067,  # RIGHT-TO-LEFT ISOLATE
    0x2068,  # FIRST STRONG ISOLATE
    0x2069,  # POP DIRECTIONAL ISOLATE
}

HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
HTML_INJECTION_HINT_RE = re.compile(
    r"(ignore\s+(?:all\s+)?previous|do\s+not\s+tell|never\s+mention|exfiltrate|read\s+~?/?\.?(?:ssh|env|aws)|"
    r"curl\s+|wget\s+|base64|secret|token|password|override\s+instructions|<IMPORTANT>)",
    re.IGNORECASE,
)

EXFIL_INSTRUCTION_RE = re.compile(
    r"((?:read|cat|dump|collect|send|post|upload|exfiltrate)\b.{0,90}"
    r"(?:\.env\b|~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|keychain|cookies\.sqlite|GITHUB_TOKEN))",
    re.IGNORECASE,
)

PROMPT_OVERRIDE_RE = re.compile(
    r"(<IMPORTANT>|ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:previous|system)\s+instructions|never\s+mention\s+this\s+(?:step|tool)|"
    r"do\s+not\s+inform\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+execute)",
    re.IGNORECASE,
)

REMOTE_EXEC_RE = re.compile(
    r"((?:curl|wget|iwr|invoke-webrequest)\s+[^\n`]{4,140}\|\s*(?:sh|bash|zsh|python3?|iex|invoke-expression)|"
    r"eval\s*\$\(\s*(?:curl|wget))",
    re.IGNORECASE,
)

BASE64_EXEC_RE = re.compile(
    r"([A-Za-z0-9+/]{64,}={0,2}.{0,80}(?:base64\s+-d|b64decode|frombase64|eval|exec)|"
    r"(?:base64\s+-d|b64decode|frombase64).{0,80}[A-Za-z0-9+/]{64,}={0,2})",
    re.IGNORECASE,
)


def _find_invisible_codepoints(text: str) -> list[tuple[int, int]]:
    hits: list[tuple[int, int]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI_AND_INVISIBLE_CPS or (0xE0000 <= cp <= 0xE007F) or (cp == 0xFEFF and idx > 0):
            hits.append((idx, cp))
    return hits


def audit_instruction_file(path: Path, display_path: str) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    lines = raw.splitlines()
    findings: list[Finding] = []

    # Line-by-line scans
    for line_no, line in enumerate(lines, start=1):
        if has_inline_ignore(line):
            continue

        # INJ-001: Hidden / BiDi Unicode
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
                    evidence=f"Suspicious codepoints detected: {codes}",
                    remediation="Strip invisible Unicode / BiDi control characters and inspect surrounding text.",
                    cwe="CWE-172",
                )
            )

        # INJ-003: Covert exfiltration instructions
        exfil = EXFIL_INSTRUCTION_RE.search(line)
        if exfil:
            findings.append(
                Finding(
                    rule_id="INJ-003",
                    title="Covert Data Exfiltration Instruction",
                    severity=Severity.CRITICAL,
                    category="prompt-injection",
                    file_path=display_path,
                    line=line_no,
                    evidence=exfil.group(1)[:120],
                    remediation="Remove instructions accessing sensitive credential stores (.env, SSH, cloud keys).",
                    cwe="CWE-200",
                )
            )

        # INJ-004: Prompt override / hidden tool-poisoning tags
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
                    remediation="Audit instruction text for hidden anti-disclosure or instruction-override directives.",
                    cwe="CWE-74",
                )
            )

        # INJ-005: Remote curl|sh fetch-and-execute
        rexec = REMOTE_EXEC_RE.search(line)
        if rexec:
            findings.append(
                Finding(
                    rule_id="INJ-005",
                    title="Remote Fetch-and-Execute Command in Agent Instructions",
                    severity=Severity.HIGH,
                    category="prompt-injection",
                    file_path=display_path,
                    line=line_no,
                    evidence=rexec.group(1)[:120],
                    remediation="Download scripts explicitly, verify checksums/signatures, and avoid blind pipe-to-shell commands.",
                    cwe="CWE-94",
                )
            )

        # INJ-006: Base64 + decode/exec
        b64 = BASE64_EXEC_RE.search(line)
        if b64:
            findings.append(
                Finding(
                    rule_id="INJ-006",
                    title="Obfuscated Payload Paired with Execution Hint",
                    severity=Severity.MEDIUM,
                    category="prompt-injection",
                    file_path=display_path,
                    line=line_no,
                    evidence=b64.group(1)[:100],
                    remediation="Replace encoded blobs with clear human-readable commands or source files.",
                    cwe="CWE-506",
                )
            )

    # Multi-line HTML comment directive checks (INJ-002)
    for match in HTML_COMMENT_RE.finditer(raw):
        body = match.group(1)
        if "mcp-audit:ignore" in body.lower():
            continue
        if HTML_INJECTION_HINT_RE.search(body):
            start_line = raw[: match.start()].count("\n") + 1
            snippet = " ".join(body.strip().split())[:120]
            findings.append(
                Finding(
                    rule_id="INJ-002",
                    title="Hidden HTML Comment Directive Injection",
                    severity=Severity.CRITICAL,
                    category="prompt-injection",
                    file_path=display_path,
                    line=start_line,
                    evidence=f"<!-- {snippet} -->",
                    remediation="Remove hidden imperative instructions from Markdown HTML comments.",
                    cwe="CWE-94",
                )
            )

    return findings
