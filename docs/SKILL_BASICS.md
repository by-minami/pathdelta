# What Is `SKILL.md`? (Beginner & Reference Guide)

This document summarizes the structure of AI Agent Skills, differences across providers, real-world public repository patterns, and **why even "just reading" a skill carries security considerations**.

---

## 1. What Is `SKILL.md`?

A `SKILL.md` file is a **reusable, on-demand instruction manual** for AI coding agents.
It typically has two parts: **YAML frontmatter** (metadata / trigger description) and a **Markdown body** (step-by-step instructions).

```markdown
---
name: my-skill
description: When and why the agent should use this skill
---

# Steps
1. Check X first
2. Run `scripts/run.py` if needed
```

### Progressive Disclosure
Agents do not load every `SKILL.md` body at startup.
They normally keep only `name` and `description` in context, and open the full body or bundled `scripts/` only when a task appears relevant.

### Difference from `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`

| File | Role |
| :--- | :--- |
| `CLAUDE.md` / `AGENTS.md` / `GEMINI.md` | Always-on project rules applied to every task |
| `SKILL.md` | Specialized workflow loaded only when needed |

---

## 2. Where Do Skills Live? (Provider Differences)

The core `SKILL.md` format follows the **Agent Skills open standard**, so it is largely shared across providers. The main differences are the **directory path** and a few **optional frontmatter fields** (such as `allowed-tools`).

| Provider | Project Path | Personal (Global) Path | Notes |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `.claude/skills/<name>/SKILL.md` | `~/.claude/skills/<name>/SKILL.md` | Supports extensions like `allowed-tools` |
| **OpenAI Codex** | `.agents/skills/<name>/SKILL.md` | `~/.agents/skills/<name>/SKILL.md` | Standard layout |
| **Gemini CLI** | `.gemini/skills/<name>/SKILL.md` | `~/.gemini/skills/<name>/SKILL.md` | May also read `.agents/skills/` |

> Because every provider uses a **directory containing `SKILL.md`**, scanning the directory lets `pathdelta` work across providers with one design.

---

## 3. What Do Public GitHub Skills Actually Look Like?

In `pathdelta`'s empirical survey ([`research/REPORT.md`](../research/REPORT.md), `n = 370` unique public GitHub repos, 95% Wilson CIs; methodology in [`research/PROTOCOL.md`](../research/PROTOCOL.md)), skills fell into three broad shapes:

1. **`SKILL.md` only** (24.9%): a single file with short natural-language instructions.
2. **`SKILL.md` + reference docs** (`references/`, `docs/`, etc.; Markdown/references only total: 55.4%).
3. **`SKILL.md` + executable scripts** (`scripts/`-like dir: 36.2% overall, **54.0%** among `100+`-star repos). Breakdown: `.py` (25.4%), `.sh/.ps1` (20.5%), `.js/.ts` (12.2%).

By contrast, only **1.1% (4 / 370)** included a `*mcp*.json` file.

### Three Real-World Patterns Observed
* **Pattern 1: Short standalone prompt** (e.g., a 60★ nested skill containing only a few lines of instructions)
* **Pattern 2: Router / index `SKILL.md`** (e.g., a 329★ root skill whose `SKILL.md` only links to `skills/<sub-skill>/SKILL.md`, where the real logic lives)
* **Pattern 3: Template `SKILL.md` + real scripts** (e.g., a 47★ root skill whose `SKILL.md` is still boilerplate while actual behavior lives in a bundled `.sh` script)

Reading only `SKILL.md` misses Patterns 2 and 3; reading only `scripts/` misses prose instructions in Pattern 1.

---

## 4. Can "Just Reading" a Skill Trigger a Security Incident?

It depends entirely on **who (or what)** is reading it:

| Reader | Risk | Why & Mitigation |
| :--- | :--- | :--- |
| **`pathdelta` Tier 1 (deterministic Python)** | **Low (safe)** | Reads target files strictly as plain text. Without `eval()`, `exec()`, `import`, or `subprocess` on target code, malicious instructions never execute. |
| **LLMs / AI agents (including coding assistants)** | **Real (caution)** | Vulnerable to **Indirect Prompt Injection**: untrusted text inside `SKILL.md` may be misinterpreted as trusted instructions, leaking secrets or running unintended commands. |

### Design Principles
1. **Run deterministic static checks first:** never execute untrusted target scripts.
2. **When using an LLM for optional triage (Tier 2 `--with-ollama`)**:
   * Grant **zero tool permissions** (no shell, filesystem writes, or external network calls).
   * Constrain output to a strict JSON schema.
   * Wrap untrusted inputs in explicit delimiter tags (`<UNTRUSTED_DATA>`).
