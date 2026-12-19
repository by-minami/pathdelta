import json
import tempfile
import unittest
from pathlib import Path

from pathdelta.io import (
    FileReadError,
    PathDeltaError,
    SnapshotValidationError,
    load_snapshot,
    parse_snapshot,
    render_json,
    render_text,
    write_output,
)
from pathdelta.models import Finding


class IoTests(unittest.TestCase):
    def test_parse_snapshot_deduplicates_capabilities_by_id(self) -> None:
        snapshot = parse_snapshot(
            {
                "skill_id": "demo",
                "version": "1.0.0",
                "capabilities": [
                    {"id": "credential_read", "source": "manual"},
                    {"id": "credential_read", "source": "scanner"},
                ],
            }
        )

        self.assertEqual([capability.id for capability in snapshot.capabilities], ["credential_read"])
        self.assertEqual(snapshot.capabilities[0].source, "manual")

    def test_parse_snapshot_rejects_invalid_schema(self) -> None:
        cases = [
            ({"skill_id": "demo", "version": "1.0.0"}, "missing required field 'capabilities'"),
            ({"skill_id": "demo", "version": "1.0.0", "capabilities": {}}, "must be an array"),
            ({"skill_id": "demo", "version": "1.0.0", "capabilities": [{}]}, "missing required field 'id'"),
            ({"skill_id": "demo", "version": "1.0.0", "capabilities": [{"id": 7}]}, "must be a string"),
        ]

        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(SnapshotValidationError, message):
                    parse_snapshot(payload)

    def test_render_text_for_no_findings(self) -> None:
        self.assertEqual(render_text([]), "[Δ] PathDelta: 0 new paths. All quiet on the skill front.")

    def test_render_text_supports_optional_ansi_color(self) -> None:
        colored = render_text([], color=True)
        self.assertIn("\033[32m", colored)
        self.assertIn("\033[0m", colored)

    def test_render_json_is_pretty_printed(self) -> None:
        before = parse_snapshot({"skill_id": "demo", "version": "1.0.0", "capabilities": []})
        after = parse_snapshot({"skill_id": "demo", "version": "1.1.0", "capabilities": []})

        rendered = render_json(before, after, [])

        self.assertEqual(json.loads(rendered)["new_attack_paths"], [])
        self.assertTrue(rendered.startswith("{\n  "))

    def test_parse_snapshot_rejects_non_string_source_and_evidence(self) -> None:
        cases = [
            ({"skill_id": "demo", "version": "1.0.0", "capabilities": [{"id": "a", "source": 123}]}, "field 'source' must be a string"),
            ({"skill_id": "demo", "version": "1.0.0", "capabilities": [{"id": "a", "evidence": []}]}, "field 'evidence' must be a string"),
        ]
        for payload, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(SnapshotValidationError, message):
                    parse_snapshot(payload)

    def test_load_snapshot_rejects_invalid_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_bytes(b"\xff\xfe\x00\x00")
            with self.assertRaises(FileReadError):
                load_snapshot(bad)

    def test_write_output_wraps_os_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_parent = Path(tmp) / "no-such-dir" / "out.json"
            with self.assertRaises(PathDeltaError):
                write_output(missing_parent, "{}")

    def test_render_json_embeds_triage_results(self) -> None:
        before = parse_snapshot({"skill_id": "demo", "version": "1.0.0", "capabilities": []})
        after = parse_snapshot({"skill_id": "demo", "version": "1.1.0", "capabilities": []})
        finding = Finding("f1", "F1", "high", ("a",), ("a",), "desc")
        rendered = render_json(before, after, [finding], triage_results={"f1": {"verdict": "suspicious", "reason": "nope"}})
        data = json.loads(rendered)
        self.assertEqual(data["new_attack_paths"][0]["triage"]["verdict"], "suspicious")
