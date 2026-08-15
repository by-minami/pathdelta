import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from pathdelta.cli import main


def write_snapshot(path, capabilities) -> None:
    path.write_text(
        json.dumps(
            {
                "skill_id": "demo",
                "version": "1.0.0",
                "capabilities": [{"id": capability} for capability in capabilities],
            }
        ),
        encoding="utf-8",
    )


class CliTests(unittest.TestCase):
    def test_cli_text_output_defaults_to_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            before = tmp_path / "before.json"
            after = tmp_path / "after.json"
            write_snapshot(before, ["credential_read"])
            write_snapshot(after, ["credential_read", "network_write"])
            stdout = StringIO()
            stderr = StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                exit_code = main(["compare", str(before), str(after)])

            self.assertEqual(exit_code, 0)
            self.assertIn("Credential Exfiltration [critical]", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")

    def test_cli_json_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            before = tmp_path / "before.json"
            after = tmp_path / "after.json"
            output = tmp_path / "report.json"
            write_snapshot(before, [])
            write_snapshot(after, [])

            exit_code = main(["compare", str(before), str(after), "--format", "json", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["new_attack_paths"], [])

    def test_cli_invalid_schema_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            before = tmp_path / "before.json"
            after = tmp_path / "after.json"
            before.write_text('{"skill_id": "demo", "version": "1.0.0"}', encoding="utf-8")
            write_snapshot(after, [])
            stderr = StringIO()

            with redirect_stderr(stderr):
                exit_code = main(["compare", str(before), str(after)])

            self.assertEqual(exit_code, 1)
            self.assertIn("Error: invalid snapshot", stderr.getvalue())
            self.assertIn("missing required field 'capabilities'", stderr.getvalue())

    def test_cli_invalid_json_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            tmp_path = Path(directory)
            before = tmp_path / "before.json"
            after = tmp_path / "after.json"
            before.write_text("{nope", encoding="utf-8")
            write_snapshot(after, [])
            stderr = StringIO()

            with redirect_stderr(stderr):
                exit_code = main(["compare", str(before), str(after)])

            self.assertEqual(exit_code, 1)
            self.assertIn("Error: invalid JSON", stderr.getvalue())
