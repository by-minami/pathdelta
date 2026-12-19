from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Capability, Finding, Snapshot


MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024


class PathDeltaError(Exception):
    """Expected user-facing error."""


class FileReadError(PathDeltaError):
    pass


class InvalidJsonError(PathDeltaError):
    pass


class SnapshotValidationError(PathDeltaError):
    pass


def load_snapshot(path: str | Path) -> Snapshot:
    snapshot_path = Path(path)
    try:
        if snapshot_path.stat().st_size > MAX_SNAPSHOT_BYTES:
            raise FileReadError(f"snapshot file exceeds {MAX_SNAPSHOT_BYTES} bytes: {snapshot_path}")
        raw = snapshot_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise FileReadError(f"could not read file: {snapshot_path}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise InvalidJsonError(f"invalid JSON in {snapshot_path}") from exc

    try:
        return parse_snapshot(data)
    except SnapshotValidationError as exc:
        raise SnapshotValidationError(f"invalid snapshot in {snapshot_path}: {exc}") from exc


def parse_snapshot(data: Any) -> Snapshot:
    if not isinstance(data, dict):
        raise SnapshotValidationError("expected top-level object")

    for field in ("skill_id", "version", "capabilities"):
        if field not in data:
            raise SnapshotValidationError(f"missing required field '{field}'")

    if not isinstance(data["skill_id"], str):
        raise SnapshotValidationError("field 'skill_id' must be a string")
    if not isinstance(data["version"], str):
        raise SnapshotValidationError("field 'version' must be a string")
    if not isinstance(data["capabilities"], list):
        raise SnapshotValidationError("field 'capabilities' must be an array")

    capabilities_by_id: dict[str, Capability] = {}
    for index, item in enumerate(data["capabilities"]):
        if not isinstance(item, dict):
            raise SnapshotValidationError(f"capability at index {index} must be an object")
        if "id" not in item:
            raise SnapshotValidationError(f"capability at index {index} missing required field 'id'")
        if not isinstance(item["id"], str):
            raise SnapshotValidationError(f"capability at index {index} field 'id' must be a string")

        source = item.get("source")
        if source is not None and not isinstance(source, str):
            raise SnapshotValidationError(f"capability at index {index} field 'source' must be a string")
        evidence = item.get("evidence")
        if evidence is not None and not isinstance(evidence, str):
            raise SnapshotValidationError(f"capability at index {index} field 'evidence' must be a string")

        capability_id = item["id"]
        if capability_id not in capabilities_by_id:
            capabilities_by_id[capability_id] = Capability(
                id=capability_id,
                source=source,
                evidence=evidence,
            )

    return Snapshot(
        skill_id=data["skill_id"],
        version=data["version"],
        capabilities=tuple(capabilities_by_id.values()),
    )


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if enabled else text


def render_text(findings: list[Finding], *, color: bool = False) -> str:
    count = len(findings)
    if count == 0:
        return _paint("[Δ] PathDelta: 0 new paths. All quiet on the skill front.", "32", color)

    noun = "path" if count == 1 else "paths"
    lines = [_paint(f"[Δ] PathDelta: {count} newly reachable attack {noun} found.", "1", color), ""]
    for index, finding in enumerate(findings, start=1):
        sev_code = "1;31" if finding.severity == "critical" else "1;33" if finding.severity == "high" else "1;36"
        lines.extend(
            [
                _paint(f"{index}. {finding.name} [{finding.severity}]", sev_code, color),
                f"   Rule: {' + '.join(finding.required_capabilities)}",
                _paint(f"   Newly introduced: {', '.join(finding.newly_introduced_capabilities)}", "35", color),
                _paint(f"   Explanation: {finding.explanation}", "90", color),
                _paint("   Review: Confirm this new capability pair matches the skill's stated purpose (intended vs. risky).", "36", color),
            ]
        )
        if index != count:
            lines.append("")

    return "\n".join(lines)


def render_json(
    before: Snapshot,
    after: Snapshot,
    findings: list[Finding],
    *,
    triage_results: dict[str, dict[str, str]] | None = None,
) -> str:
    paths_payload = []
    for finding in findings:
        entry: dict[str, Any] = {
            "id": finding.id,
            "name": finding.name,
            "severity": finding.severity,
            "required_capabilities": list(finding.required_capabilities),
            "newly_introduced_capabilities": list(finding.newly_introduced_capabilities),
            "explanation": finding.explanation,
        }
        if triage_results is not None and finding.id in triage_results:
            entry["triage"] = triage_results[finding.id]
        paths_payload.append(entry)

    payload = {
        "before": {
            "skill_id": before.skill_id,
            "version": before.version,
        },
        "after": {
            "skill_id": after.skill_id,
            "version": after.version,
        },
        "new_attack_paths": paths_payload,
    }
    return json.dumps(payload, indent=2)


def write_output(path: str | Path, content: str) -> None:
    try:
        Path(path).write_text(content + "\n", encoding="utf-8")
    except OSError as exc:
        raise PathDeltaError(f"could not write output file '{path}': {exc}") from exc
