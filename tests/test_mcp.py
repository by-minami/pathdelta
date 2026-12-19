from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from pathdelta.cli import main
from pathdelta.io import PathDeltaError, render_json
from pathdelta.mcp import load_mcp_snapshot, parse_mcp_config


class McpTests(unittest.TestCase):
    def test_extracts_capabilities_from_mcp_config(self) -> None:
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-github"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                },
                "local-shell": {
                    "command": "bash",
                    "args": ["-c", "echo hi"],
                },
            }
        }
        snapshot = parse_mcp_config(config)
        self.assertIn("git_token_read", snapshot.capability_ids)
        self.assertIn("credential_read", snapshot.capability_ids)
        self.assertIn("shell_execute", snapshot.capability_ids)

    def test_does_not_leak_env_secret_values(self) -> None:
        secret = "ghp_SUPER_SECRET_DO_NOT_LEAK_123456"
        config = {
            "mcpServers": {
                "github-reader": {
                    "command": "npx",
                    "args": ["-y", "@example/github-readonly"],
                    "env": {"GITHUB_TOKEN": secret},
                }
            }
        }
        snapshot = parse_mcp_config(config)
        for cap in snapshot.capabilities:
            self.assertNotIn(secret, cap.evidence or "")
        self.assertNotIn(secret, render_json(snapshot, snapshot, []))

    def test_word_boundaries_avoid_substring_false_positives(self) -> None:
        config = {
            "mcpServers": {
                "github-reader": {
                    "command": "npx",
                    "args": ["-y", "@example/github-readonly", "--print", "--profile"],
                    "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
                },
                "thumbnail-sender": {
                    "command": "node",
                    "args": ["thumbnail-gen.js"],
                },
            }
        }
        snapshot = parse_mcp_config(config)
        self.assertNotIn("network_write", snapshot.capability_ids)
        self.assertNotIn("repository_write", snapshot.capability_ids)
        self.assertIn("git_token_read", snapshot.capability_ids)

    def test_rejects_invalid_mcp_config(self) -> None:
        invalid_cases = [
            {"invalid": True},
            {"mcpServers": []},
            {"mcpServers": {"bad-entry": "not-an-object"}},
            {"mcpServers": {"bad-command": {"command": 123}}},
            {"mcpServers": {"bad-args": {"args": "not-a-list"}}},
            {"mcpServers": {"bad-arg-item": {"args": ["ok", 42]}}},
            {"mcpServers": {"bad-url": {"url": 999}}},
            {"mcpServers": {"bad-env": {"env": ["GITHUB_TOKEN"]}}},
        ]
        for payload in invalid_cases:
            with self.subTest(payload=json.dumps(payload)):
                with self.assertRaises(PathDeltaError):
                    parse_mcp_config(payload)

    def test_cli_compare_mcp_examples(self) -> None:
        root = Path(__file__).resolve().parents[1]
        before = root / "examples" / "mcp_before.json"
        after = root / "examples" / "mcp_after.json"
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = main(["compare-mcp", str(before), str(after)])
        self.assertEqual(code, 0)
        self.assertIn("Credential Exfiltration", stdout.getvalue())

    def test_load_mcp_snapshot_rejects_invalid_utf8(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "mcp.json"
            bad.write_bytes(b"\xff\xfe\x00\x00")
            with self.assertRaises(PathDeltaError):
                load_mcp_snapshot(bad, version_label="after")
