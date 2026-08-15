from __future__ import annotations

from .models import Rule

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}

MVP_RULES: tuple[Rule, ...] = (
    Rule(
        id="credential_exfiltration",
        name="Credential Exfiltration",
        severity="critical",
        requires=("credential_read", "network_write"),
        description="The skill can read credentials and send data over the network.",
    ),
    Rule(
        id="data_exfiltration",
        name="Data Exfiltration",
        severity="high",
        requires=("sensitive_file_read", "network_write"),
        description="The skill can read sensitive files and send data over the network.",
    ),
    Rule(
        id="command_execution",
        name="Command Execution",
        severity="critical",
        requires=("untrusted_input", "shell_execute"),
        description="The skill can pass untrusted input into shell execution.",
    ),
    Rule(
        id="repository_compromise",
        name="Repository Compromise",
        severity="high",
        requires=("git_token_read", "repository_write"),
        description="The skill can read Git credentials and write to a repository.",
    ),
)


def finding_sort_key(finding_id: str, severity: str) -> tuple[int, str]:
    return (SEVERITY_ORDER[severity], finding_id)
