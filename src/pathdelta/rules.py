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
    Rule(
        id="hidden_instruction_injection",
        name="Hidden Instruction / Prompt Injection (ASI01)",
        severity="high",
        requires=("hidden_instruction",),
        description="The update introduces hidden HTML comments or instruction-override wording in SKILL.md.",
    ),
    Rule(
        id="remote_code_loader",
        name="Remote Code Fetch & Execute (ASI04)",
        severity="critical",
        requires=("remote_exec",),
        description="The update can fetch remote content and execute it immediately (e.g., curl | sh or exec(http)).",
    ),
)


def finding_sort_key(finding_id: str, severity: str) -> tuple[int, str]:
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity '{severity}' for rule '{finding_id}'")
    return (SEVERITY_ORDER[severity], finding_id)
