from __future__ import annotations

from .models import Finding, Rule, Snapshot
from .rules import MVP_RULES, finding_sort_key


def compare_snapshots(
    before: Snapshot,
    after: Snapshot,
    rules: tuple[Rule, ...] = MVP_RULES,
) -> list[Finding]:
    before_ids = before.capability_ids
    after_ids = after.capability_ids
    findings: list[Finding] = []

    for rule in rules:
        required = frozenset(rule.requires)
        before_satisfied = required.issubset(before_ids)
        after_satisfied = required.issubset(after_ids)

        if before_satisfied or not after_satisfied:
            continue

        newly_introduced = tuple(capability for capability in rule.requires if capability not in before_ids)
        findings.append(
            Finding(
                id=rule.id,
                name=rule.name,
                severity=rule.severity,
                required_capabilities=rule.requires,
                newly_introduced_capabilities=newly_introduced,
                explanation=rule.description,
            )
        )

    return sorted(findings, key=lambda finding: finding_sort_key(finding.id, finding.severity))
