# Security Policy

## Reporting a Vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub Private Vulnerability Reporting: [Report a vulnerability](https://github.com/by-minami/pathdelta/security/advisories/new) (available once the repository is public).

Helpful details to include:
- Affected command or module, and version/commit
- OS and Python version (if relevant)
- Minimal anonymized reproduction steps (do not include real secrets)
- Impact: what an attacker can control or obtain

This is a personal side project maintained on a best-effort basis with no guaranteed response timeline.

## Scope

### In Scope
- Arbitrary code execution or unintended file access while scanning untrusted skill directories
- Secret value leakage into CLI output, JSON reports, or evidence strings
- Path traversal or symlink escape outside the target skill directory
- Handling bugs in `triage.py` that bypass `unknown` fallback or break JSON validation

### Out of Scope
- Known heuristic limits of regex matching or intra-scope Python AST analysis
- Advisory misclassification by an LLM when `--with-llm` is enabled
- Security issues inside third-party skills being scanned by `pathdelta`
