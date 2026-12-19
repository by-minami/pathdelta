import unittest

from pathdelta.engine import compare_snapshots
from pathdelta.models import Capability, Snapshot


def snapshot(*capability_ids: str) -> Snapshot:
    return Snapshot(
        skill_id="demo",
        version="1.0.0",
        capabilities=tuple(Capability(id=capability_id) for capability_id in capability_ids),
    )


class EngineTests(unittest.TestCase):
    def test_reports_new_credential_exfiltration_path(self) -> None:
        findings = compare_snapshots(snapshot("credential_read"), snapshot("credential_read", "network_write"))

        self.assertEqual([finding.id for finding in findings], ["credential_exfiltration"])
        self.assertEqual(findings[0].newly_introduced_capabilities, ("network_write",))

    def test_reports_no_path_when_rule_is_incomplete(self) -> None:
        self.assertEqual(compare_snapshots(snapshot(), snapshot("credential_read")), [])

    def test_does_not_report_already_existing_path(self) -> None:
        findings = compare_snapshots(
            snapshot("credential_read", "network_write"),
            snapshot("credential_read", "network_write", "shell_execute"),
        )

        self.assertEqual(findings, [])

    def test_sorts_multiple_paths_by_severity_then_rule_id(self) -> None:
        findings = compare_snapshots(
            snapshot(),
            snapshot("credential_read", "network_write", "sensitive_file_read"),
        )

        self.assertEqual([finding.id for finding in findings], ["credential_exfiltration", "data_exfiltration"])

    def test_ignores_unknown_capabilities(self) -> None:
        self.assertEqual(compare_snapshots(snapshot(), snapshot("calendar_read")), [])

    def test_reports_asi01_and_asi04_single_capability_rules(self) -> None:
        findings = compare_snapshots(snapshot(), snapshot("hidden_instruction", "remote_exec"))
        self.assertEqual([f.id for f in findings], ["remote_code_loader", "hidden_instruction_injection"])
