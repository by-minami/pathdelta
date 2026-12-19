# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `pathdelta`, **please do not open a public issue**.

Instead, use GitHub's **Private Vulnerability Reporting** feature on this repository (Security tab -> Report a vulnerability).

Include:
- Affected command / module (`compare`, `compare-mcp`, `compare-dir`, `py_ast.py`, or `triage.py`)
- Minimal reproduction steps or fixture files
- Expected vs. actual behavior

## Security Design Notes

- **Tier 1 (`io.py`, `mcp.py`, `scanner.py`, `py_ast.py`)** reads target files strictly as plain text and **never executes** untrusted scripts.
- **Secret handling**: Raw hardcoded secret values and `mcp.json` environment values are masked rather than emitted into evidence strings.
- **Tier 2 (`triage.py`, `--with-ollama`)** is **off by default**, grants the local model zero tool permissions, isolates untrusted inputs with `<UNTRUSTED_DATA>` tags, and enforces strict JSON parsing. It is advisory triage only, never an automated security boundary.
