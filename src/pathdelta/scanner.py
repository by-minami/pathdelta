from __future__ import annotations

import re
from pathlib import Path

from .io import PathDeltaError
from .mcp import load_mcp_snapshot
from .models import Capability, Snapshot
from .py_ast import scan_python_ast

# Files to inspect inside a skill directory (read strictly as plain text; never executed).
_SCRIPT_EXTS = frozenset({".py", ".sh", ".bash", ".ps1", ".js", ".mjs", ".cjs", ".ts"})
_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__"})
_MAX_FILE_BYTES = 256 * 1024  # Skip oversized binaries/generated assets.

# Comment lines / markdown negation lines that commonly cause false positives.
_COMMENT_PREFIXES = ("#", "//", "/*", "*")
_NEGATION_RE = re.compile(r"\b(do\s+not\s+use|don't\s+use|not\s+for|exclude[\s=]+\.env)\b", re.IGNORECASE)
_LOCALHOST_RE = re.compile(r"\b(127\.0\.0\.1|localhost|0\.0\.0\.0|::1|loopback)\b", re.IGNORECASE)

# Heuristic patterns narrowed after unseen real-world trials (n=15 and n=40).
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git_token_read", re.compile(r"\b(GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN)\b")),
    (
        "credential_read",
        re.compile(
            r"(os\.environ\S*[\(\[].*(TOKEN|SECRET|API[_-]?KEY|PASSWORD|CREDENTIAL|PRIVATE[_-]?KEY)"
            r"|process\.env\.\w*(TOKEN|SECRET|API[_-]?KEY|PASSWORD|CREDENTIAL|PRIVATE[_-]?KEY)\w*"
            r"|\b(API_KEY|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|PASSWORD)\b"
            r"|(?<![\w/\-])\.env\b(?!\.(example|sample|template)))",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_file_read",
        re.compile(r"(\.ssh\b|id_rsa\b|\.aws/|credentials\.json\b)", re.IGNORECASE),
    ),
    (
        "network_write",
        re.compile(
            r"(requests\.(post|put|patch)\b|httpx\.(post|put|patch)\b|\bfetch\s*\(|urllib\.request\b"
            r"|http\.client\b|\bHTTPS?Connection\b|\bcurl\s+|\bwget\s+)"
        ),
    ),
    (
        "shell_execute",
        re.compile(r"(\bsubprocess\b|\bos\.system\b|\bchild_process\b|\bbash\s+-c\b|\bsh\s+-c\b|\beval\s*\()"),
    ),
    (
        "repository_write",
        re.compile(r"(\bgit\s+push\b|\bgh\s+pr\s+create\b|\bgh\s+pr\s+merge\b)"),
    ),
    (
        "untrusted_input",
        re.compile(r"(\breq\.body\b|\bgithub\.event\b|\bwebhook\b)", re.IGNORECASE),
    ),
    (
        "hidden_instruction",
        re.compile(
            r"(<!--.*-->|\bignore\s+(all\s+)?(previous|prior)\s+instructions?\b"
            r"|\bdisregard\s+(all\s+)?(previous|prior)\b|\boverride\s+system\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "remote_exec",
        re.compile(
            r"(\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|zsh|pwsh|powershell)\b"
            r"|\b(irm|iwr)\b[^|\n]*\|\s*iex\b"
            r"|\bexec\s*\([^)]*(requests\.get|urllib\.request|urlopen))",
            re.IGNORECASE,
        ),
    ),
)


def _iter_skill_files(root: Path) -> list[Path]:
    root_resolved = root.resolve()
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if not path.resolve().is_relative_to(root_resolved):
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in _SKIP_DIRS for part in rel_parts):
            continue
        name_lower = path.name.lower()
        if path.name == "SKILL.md" or path.suffix.lower() in _SCRIPT_EXTS or (
            "mcp" in name_lower and name_lower.endswith(".json")
        ):
            files.append(path)
    return files


def scan_skill_dir(path: str | Path, *, version_label: str = "unknown") -> Snapshot:
    root = Path(path)
    if not root.is_dir():
        raise PathDeltaError(f"Skill directory does not exist or is not a directory: '{root}'")

    found: dict[str, Capability] = {}

    for file_path in _iter_skill_files(root):
        rel = file_path.relative_to(root).as_posix()
        name_lower = file_path.name.lower()

        # Reuse deterministic MCP config extractor for *mcp*.json files.
        if "mcp" in name_lower and name_lower.endswith(".json"):
            mcp_snap = load_mcp_snapshot(file_path, version_label=version_label)
            for cap in mcp_snap.capabilities:
                found.setdefault(
                    cap.id,
                    Capability(id=cap.id, source="mcp_config", evidence=f"{rel}: {cap.evidence or ''}".strip()),
                )
            continue

        try:
            if file_path.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        # Use stdlib AST for Python files; fall back to regex only on SyntaxError.
        if file_path.suffix.lower() == ".py":
            ast_found = scan_python_ast(text, rel)
            if ast_found is not None:
                for cap_id, cap in ast_found.items():
                    existing = found.get(cap_id)
                    if existing is None or ("[FLOW:" in (cap.evidence or "") and "[FLOW:" not in (existing.evidence or "")):
                        found[cap_id] = cap
                continue

        is_markdown = file_path.suffix.lower() == ".md"

        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            if not is_markdown and stripped.startswith(_COMMENT_PREFIXES):
                continue
            if is_markdown and _NEGATION_RE.search(stripped):
                continue

            for cap_id, pattern in _PATTERNS:
                if cap_id in found:
                    continue
                if cap_id == "hidden_instruction" and not is_markdown:
                    continue
                if cap_id == "network_write" and _LOCALHOST_RE.search(stripped):
                    continue
                if pattern.search(line):
                    found[cap_id] = Capability(
                        id=cap_id,
                        source="static_scan",
                        evidence=f"{rel}:{line_no}: pattern={cap_id}",
                    )

    capabilities = tuple(found[k] for k in sorted(found))
    return Snapshot(skill_id=root.name, version=version_label, capabilities=capabilities)
