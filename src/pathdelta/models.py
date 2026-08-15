from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    source: str | None = None
    evidence: str | None = None


@dataclass(frozen=True)
class Snapshot:
    skill_id: str
    version: str
    capabilities: tuple[Capability, ...]

    @property
    def capability_ids(self) -> frozenset[str]:
        return frozenset(capability.id for capability in self.capabilities)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    requires: tuple[str, ...]
    description: str


@dataclass(frozen=True)
class Finding:
    id: str
    name: str
    severity: str
    required_capabilities: tuple[str, ...]
    newly_introduced_capabilities: tuple[str, ...]
    explanation: str
