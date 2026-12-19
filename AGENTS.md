# AGENTS.md

## Project

PathDelta is a zero-dependency Python CLI that compares normalized AI Agent Skill capability snapshots, `mcp.json` configurations, and Skill directories (`compare-dir`: `SKILL.md`, script files, and `*mcp*.json` read strictly as plain text, with stdlib Python AST + 2-pass intra-scope taint tracking in `py_ast.py`) to report newly reachable security capability combinations. It also includes an optional, off-by-default Tier 2 triage flag (`triage.py`, `--with-llm`, alias `--with-ollama`, tool-less JSON-only advisory mode targeting an OpenAI-compatible endpoint such as loopback Ollama by default).

Keep the project local-first, deterministic by default, and dependency-free. Do not add general repository scanning outside Skill directories, runtime code execution of targets, default-on network/cloud LLM calls, a UI, or persistence unless explicitly requested. When `PATHDELTA_LLM_API_KEY` is configured for a non-loopback `--llm-url`, require HTTPS.

## Workflow

- Do not push directly to `main`.
- For non-trivial work, identify or create a related GitHub Issue.
- Work on a dedicated branch using `feature/`, `fix/`, `test/`, `docs/`, `refactor/`, `chore/`, or `security/` prefixes.
- Keep changes focused and avoid unrelated refactoring.
- Merge changes through a Pull Request only after tests pass and the change has been reviewed.

## Implementation

- Read the relevant source files and tests before editing.
- Prefer the smallest change that satisfies the requirements.
- Follow the existing project structure and naming conventions.
- Use structured JSON parsing and preserve clear errors for invalid input.
- Do not silently ignore malformed or unexpected data.
- Do not add dependencies without explaining why they are needed.
- Do not modify unrelated files.

## Security

Changes to rules, reachability logic, input validation, or output interpretation are security-sensitive.

- Explain changed security assumptions.
- Add tests for positive and negative cases.
- Check for false positives, false negatives, malformed input, and missing fields.
- Preserve deterministic and reproducible behavior.
- Do not add network access, secret handling, or telemetry without explicit approval.

## Testing

Run the full test suite before completing work:

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

When behavior changes, add or update tests. When CLI behavior changes, also verify the documented examples and JSON output where relevant.

Do not claim tests passed if they were not run. Report any inability to run them.

## AI-assisted work

Before finishing a task, report:

1. What changed.
2. Which files changed.
3. Which tests were run and their results.
4. Known limitations or security risks.

Review AI-generated code and the final diff before integration. Do not invent command output or completed work.
