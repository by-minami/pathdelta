from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pathdelta.models import Capability, Finding, Snapshot
from pathdelta.triage import extract_stated_purpose, parse_triage_response, triage_finding


class _FakeResponse:
    def __init__(self, body: dict) -> None:
        self._bytes = json.dumps(body).encode("utf-8")

    def read(self) -> bytes:
        return self._bytes

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TriageTests(unittest.TestCase):
    def test_extract_stated_purpose_from_frontmatter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SKILL.md").write_text(
                "---\nname: demo\ndescription: Format local markdown files.\n---\n# Demo\n",
                encoding="utf-8",
            )
            self.assertEqual(extract_stated_purpose(root), "Format local markdown files.")

    def test_parse_triage_response_handles_invalid_verdict_and_json(self) -> None:
        self.assertEqual(parse_triage_response("not json")["verdict"], "unknown")
        self.assertEqual(parse_triage_response('{"verdict": "maybe", "reason": "x"}')["verdict"], "unknown")
        ok = parse_triage_response('{"verdict": "consistent", "reason": "Matches API purpose."}')
        self.assertEqual(ok["verdict"], "consistent")

    def test_triage_finding_uses_injected_opener(self) -> None:
        finding = Finding(
            id="credential_exfiltration",
            name="Credential Exfiltration",
            severity="critical",
            required_capabilities=("credential_read", "network_write"),
            newly_introduced_capabilities=("network_write",),
            explanation="Reads creds and posts.",
        )
        snap = Snapshot(
            skill_id="demo",
            version="after",
            capabilities=(
                Capability(id="credential_read", source="python_ast", evidence="a.py:1: env 'API_KEY'"),
                Capability(id="network_write", source="python_ast", evidence="a.py:2: .post() [FLOW: token]"),
            ),
        )

        def fake_opener(req, timeout=60):
            return _FakeResponse(
                {"choices": [{"message": {"content": '{"verdict": "suspicious", "reason": "Offline tool should not POST."}'}}]}
            )

        res = triage_finding("Format markdown locally.", finding, snap, opener=fake_opener)
        self.assertEqual(res["verdict"], "suspicious")
        self.assertIn("Offline", res["reason"])
