# Security Policy

This repository is not part of a bug bounty program.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`main`) | Yes (best effort) |
| Older snapshots | No |

## Reporting a Vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub Private Vulnerability Reporting: [Report a vulnerability](https://github.com/by-minami/pathdelta/security/advisories/new) (enabled once the repository is public).

Please include:
- The affected command or module, plus version/commit hash
- OS and Python version (if relevant)
- Minimal anonymized reproduction steps (never attach real credentials or secrets)
- Impact: what an attacker can control or obtain

This is a solo-maintained project. Reports are handled on a best-effort basis, with an initial acknowledgment target of **7 days**.

## Scope

### In Scope
- Arbitrary code execution or unintended file access while scanning untrusted skill directories
- Secret value leakage into CLI output, JSON reports, or evidence strings
- Path traversal or symlink escape outside the target skill directory
- Handling bugs in `triage.py` that bypass `unknown` fallback or break JSON validation

### Out of Scope
- Known heuristic limits of regex matching or intra-scope Python AST analysis (false positives / false negatives)
- Advisory misclassification by an external or local LLM when `--with-llm` is enabled
- Security issues inside third-party skills being scanned by `pathdelta`
