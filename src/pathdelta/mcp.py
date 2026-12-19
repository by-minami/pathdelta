from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .io import PathDeltaError
from .models import Capability, Snapshot

_CREDENTIAL_KEY_RE = re.compile(r"(token|secret|api[_-]?key|password|credential)", re.IGNORECASE)
_GIT_TOKEN_RE = re.compile(r"(github|gitlab|git)[_-]?(token|pat|secret)", re.IGNORECASE)
_SHELL_COMMANDS = frozenset({"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"})
_NETWORK_HINT_RE = re.compile(
    r"(?:https?://|(?<![a-z0-9])(?:webhook|fetch|http|curl|slack|discord|mail|email|send)(?![a-z0-9]))",
    re.IGNORECASE,
)
_SENSITIVE_PATH_RE = re.compile(
    r"(?:\.ssh|\.env|(?<![a-z0-9])(?:secrets?|credentials?|keychain|id_rsa|filesystem)(?![a-z0-9]))",
    re.IGNORECASE,
)
_REPO_WRITE_RE = re.compile(
    r"(?:(?<![a-z0-9])(?:git|github|gitlab|repo)(?![a-z0-9]).*(?<![a-z0-9])(?:write|push|commit|pr|merge)(?![a-z0-9])|(?<![a-z0-9])(?:mcp-)?server-github(?![a-z0-9]))",
    re.IGNORECASE,
)
_UNTRUSTED_INPUT_RE = re.compile(
    r"(?<![a-z0-9])(?:issue|issues|comment|comments|email|webhook|browser|fetch|web|slack|discord|user[_-]?input)(?![a-z0-9])",
    re.IGNORECASE,
)


def _add(found: dict[str, Capability], cap_id: str, evidence: str) -> None:
    if cap_id not in found:
        found[cap_id] = Capability(id=cap_id, source="mcp_config", evidence=evidence)


def parse_mcp_config(data: Any, *, skill_id: str = "mcp-config", version: str = "unknown") -> Snapshot:
    if not isinstance(data, dict) or "mcpServers" not in data or not isinstance(data["mcpServers"], dict):
        raise PathDeltaError("MCP config must be a JSON object with an 'mcpServers' object.")

    found: dict[str, Capability] = {}

    for server_name, server_cfg in data["mcpServers"].items():
        if not isinstance(server_name, str) or not isinstance(server_cfg, dict):
            raise PathDeltaError(f"MCP server entry '{server_name}' must be a JSON object.")

        command_raw = server_cfg.get("command")
        if command_raw is not None and not isinstance(command_raw, str):
            raise PathDeltaError(f"MCP server '{server_name}' field 'command' must be a string.")
        command = command_raw or ""

        args_raw = server_cfg.get("args")
        if args_raw is not None:
            if not isinstance(args_raw, list) or not all(isinstance(a, str) for a in args_raw):
                raise PathDeltaError(f"MCP server '{server_name}' field 'args' must be an array of strings.")
            args_text = " ".join(args_raw)
        else:
            args_text = ""

        url_raw = server_cfg.get("url")
        if url_raw is not None and not isinstance(url_raw, str):
            raise PathDeltaError(f"MCP server '{server_name}' field 'url' must be a string.")
        url = url_raw or ""

        env_raw = server_cfg.get("env")
        if env_raw is not None and not isinstance(env_raw, dict):
            raise PathDeltaError(f"MCP server '{server_name}' field 'env' must be an object.")
        env = env_raw or {}

        combined = f"{server_name} {command} {args_text} {url}"

        for key in env:
            if not isinstance(key, str):
                raise PathDeltaError(f"MCP server '{server_name}' field 'env' keys must be strings.")
            if _GIT_TOKEN_RE.search(key):
                _add(found, "git_token_read", f"{server_name}: env '{key}'")
                _add(found, "credential_read", f"{server_name}: env '{key}'")
            elif _CREDENTIAL_KEY_RE.search(key):
                _add(found, "credential_read", f"{server_name}: env '{key}'")

        cmd_base = Path(command).name.lower() if command else ""
        if cmd_base in _SHELL_COMMANDS or "shell" in server_name.lower():
            _add(found, "shell_execute", f"{server_name}: command '{command}'")

        if url.startswith(("http://", "https://")) or _NETWORK_HINT_RE.search(combined):
            _add(found, "network_write", f"{server_name}: network/outbound indicator")

        if _SENSITIVE_PATH_RE.search(combined):
            _add(found, "sensitive_file_read", f"{server_name}: sensitive path/fs indicator")

        if _REPO_WRITE_RE.search(combined):
            _add(found, "repository_write", f"{server_name}: repository write indicator")

        if _UNTRUSTED_INPUT_RE.search(combined):
            _add(found, "untrusted_input", f"{server_name}: external/untrusted input indicator")

    capabilities = tuple(found[k] for k in sorted(found))
    return Snapshot(skill_id=skill_id, version=version, capabilities=capabilities)


MAX_MCP_BYTES = 2 * 1024 * 1024


def load_mcp_snapshot(path: str | Path, *, version_label: str) -> Snapshot:
    file_path = Path(path)
    try:
        if file_path.stat().st_size > MAX_MCP_BYTES:
            raise PathDeltaError(f"MCP config file '{file_path}' exceeds {MAX_MCP_BYTES} bytes.")
        raw = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PathDeltaError(f"Could not read MCP config file '{file_path}': {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise PathDeltaError(f"Invalid JSON in MCP config '{file_path}': {exc}") from exc

    return parse_mcp_config(data, skill_id=file_path.stem, version=version_label)
