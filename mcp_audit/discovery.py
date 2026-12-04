"""Workspace discovery, ignore filtering, and integrity lock/verify support."""

from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
}

MCP_CONFIG_EXACT_NAMES = {
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    ".claude.json",
    "opencode.json",
}

MCP_CONFIG_PATH_SUFFIXES = (
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".windsurf/mcp.json",
    ".gemini/antigravity/mcp_config.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
)

INSTRUCTION_EXACT_NAMES = {
    "SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "copilot-instructions.md",
}

INSTRUCTION_PATH_CONTAINS = (
    "/.cursor/rules/",
    "/.github/instructions/",
    "/.claude/commands/",
    "/.claude/agents/",
    "/.gemini/",
    "/.agent/",
)

INSTRUCTION_EXTENSIONS = {".md", ".mdc", ".txt", ".rules"}

INLINE_IGNORE_MARKERS = ("mcp-audit:ignore", "mcp-audit: ignore")
LOCK_FILENAME = ".mcp-audit-lock.json"


@dataclass(slots=True)
class DiscoveredTargets:
    root: Path
    mcp_configs: list[Path]
    instruction_files: list[Path]
    ignore_patterns: list[str]


def load_ignore_patterns(root: Path) -> list[str]:
    ignore_file = root / ".mcpauditignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    for raw in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.replace("\\", "/").lstrip("./"))
    return patterns


def is_ignored(path: Path, root: Path, patterns: list[str]) -> bool:
    if not patterns:
        return False
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    name = path.name
    for pat in patterns:
        clean = pat.rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat):
            return True
        if rel == clean or rel.startswith(clean + "/"):
            return True
    return False


def has_inline_ignore(line_text: str) -> bool:
    lower = line_text.lower()
    return any(marker in lower for marker in INLINE_IGNORE_MARKERS)


def _looks_like_mcp_json(path: Path) -> bool:
    try:
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        if len(raw) > 2_000_000:
            return False
        data = json.loads(raw)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    return any(k in data for k in ("mcpServers", "servers", "mcp"))


def discover_targets(target: Path, include_global: bool = False) -> DiscoveredTargets:
    root = target.resolve()
    if root.is_file():
        patterns = load_ignore_patterns(root.parent)
        if root.suffix.lower() == ".json":
            return DiscoveredTargets(root.parent, [root], [], patterns)
        return DiscoveredTargets(root.parent, [], [root], patterns)

    patterns = load_ignore_patterns(root)
    mcp_configs: list[Path] = []
    instruction_files: list[Path] = []
    seen: set[Path] = set()

    def consider(file_path: Path) -> None:
        resolved = file_path.resolve()
        if resolved in seen or not resolved.is_file() or resolved.name == LOCK_FILENAME:
            return
        if is_ignored(resolved, root, patterns):
            return
        seen.add(resolved)

        posix = resolved.as_posix()
        name = resolved.name

        if name in MCP_CONFIG_EXACT_NAMES or any(posix.endswith(s) for s in MCP_CONFIG_PATH_SUFFIXES):
            mcp_configs.append(resolved)
            return

        if resolved.suffix.lower() == ".json" and "mcp" in name.lower():
            mcp_configs.append(resolved)
            return

        if resolved.suffix.lower() == ".json" and _looks_like_mcp_json(resolved):
            mcp_configs.append(resolved)
            return

        if name in INSTRUCTION_EXACT_NAMES:
            instruction_files.append(resolved)
            return

        if resolved.suffix.lower() in INSTRUCTION_EXTENSIONS and any(
            frag in posix for frag in INSTRUCTION_PATH_CONTAINS
        ):
            instruction_files.append(resolved)

    def walk(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if entry.is_dir():
                if entry.name in SKIP_DIRS or is_ignored(entry, root, patterns):
                    continue
                walk(entry)
            elif entry.is_file():
                consider(entry)

    walk(root)

    if include_global:
        home = Path.home()
        global_candidates = [
            home / ".claude.json",
            home / ".claude" / "settings.json",
            home / ".cursor" / "mcp.json",
            home / ".gemini" / "antigravity" / "mcp_config.json",
            home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
            home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
            home / ".config" / "Claude" / "claude_desktop_config.json",
        ]
        for cand in global_candidates:
            if cand.is_file():
                resolved = cand.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    mcp_configs.append(resolved)

    mcp_configs.sort()
    instruction_files.sort()
    return DiscoveredTargets(root, mcp_configs, instruction_files, patterns)


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def create_lockfile(root: Path, targets: DiscoveredTargets) -> Path:
    entries: dict[str, dict[str, str]] = {}
    for kind, files in (("mcp_config", targets.mcp_configs), ("instruction", targets.instruction_files)):
        for f in files:
            try:
                key = f.relative_to(root).as_posix()
            except ValueError:
                key = f.as_posix()
            entries[key] = {
                "kind": kind,
                "sha256": compute_sha256(f),
            }
    lock_path = root / LOCK_FILENAME
    payload = {
        "schema": "mcp-audit-lock/v1",
        "files": dict(sorted(entries.items())),
    }
    lock_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return lock_path
