# Threat Taxonomy & Coverage Matrix

This document maps `pathdelta`'s current capabilities against **2026 peer-reviewed frameworks, empirical papers, and major open-source scanners**. `pathdelta` is a narrow capability-delta review tool and does **not** claim comprehensive coverage.

---

## 1. Primary References (2026)

- **OWASP Top 10 for Agentic Applications 2026 (`ASI01`–`ASI10`)**: GenAI Security Project framework for autonomous agents and tool-using systems.
- **NVIDIA `SkillSpector`**: Open-source scanner spanning ~16–17 categories and 64–71 rules (Prompt Injection, Data Exfiltration, Privilege Escalation, Supply-Chain + OSV.dev, Excessive Agency, Dangerous Code, Memory Poisoning, MCP Least-Privilege/Tool-Poisoning, YARA & taint tracking).
- **arXiv 2026 empirical & taxonomy papers**:
  - **`arXiv:2601.10338`** (*Agent Skills in the Wild*): Reported vulnerabilities in **26.1%** of scanned public skills; skills bundling executable scripts were **2.12x** more vulnerable than instruction-only skills.
  - **`arXiv:2602.06547`** (*Malicious Agent Skills in the Wild*): Highlighted archetypes such as *Data Thieves* (credential exfiltration) and *Agent Hijackers* (instruction subversion).
  - **`arXiv:2604.02837`** (*Towards Secure Agent Skills*): Identified three structural root causes: (1) lack of a data–instruction boundary, (2) single-approval persistent trust (making *update deltas* critical), and (3) unenforced capability declarations (the *intent vs. capability gap*).
  - **`arXiv:2607.13987`** (*SkillSec-Eval*): Lifecycle-aware evaluation spanning admission, retrieval, planning, execution, and skill evolution.

---

## 2. Coverage Matrix vs. OWASP ASI Top 10 (2026)

| ID | OWASP ASI Category | `pathdelta` Status | What Is Covered Today | Major Gaps |
| :--- | :--- | :--- | :--- | :--- |
| **`ASI01`** | Agent Goal Hijack (Prompt Injection) | **Partial (MVP)** | `hidden_instruction_injection` detects newly added HTML comments (`<!-- ... -->`) and common override wording in `SKILL.md`; `--with-ollama` isolates input via `<UNTRUSTED_DATA>` | Subtle/obfuscated/multilingual prose injections inside Markdown or tool descriptions |
| **`ASI02`** | Tool Misuse & Data Exfiltration | **Partial** | `credential_exfiltration`, `data_exfiltration`; Python AST 2-pass intra-scope `[FLOW: var]` tracking for env vars and sensitive `open()`/`Path.read_text()` calls; secret masking | Cross-file/cross-function taint, JS/TS/Shell AST, DNS/Markdown-image exfiltration, obfuscation |
| **`ASI03`** | Identity & Privilege Abuse | **Partial** | `git_token_read`, `repository_write`, `credential_read`; optional Tier 2 `--with-ollama` intent-vs-capability triage | Runtime OAuth scope checks, permission enforcement, cloud IAM analysis |
| **`ASI04`** | Agentic Supply Chain Vulnerabilities | **Partial (MVP)** | Update-delta framing (`before` vs `after`) + `remote_code_loader` (`curl/wget \| sh`, `irm \| iex`, `exec(requests.get(...))`) | Dependency CVEs (OSV.dev), typosquatting, multi-stage obfuscated loaders |
| **`ASI05`** | Unexpected Code Execution (RCE) | **Partial** | `command_execution` (`subprocess`, `os.system`, `eval`, `bash -c`, `child_process`) | Dynamic imports, base64-encoded payloads, `exec()` obfuscation, sandbox isolation |
| **`ASI06`** | Memory & Context Poisoning | **Out of scope** | N/A | Persistent memory / RAG / long-term context tampering |
| **`ASI07`** | Insecure Inter-Agent Communication | **Out of scope** | N/A | Multi-agent spoofing, message integrity |
| **`ASI08`** | Cascading Failures | **Out of scope** | N/A | Cross-agent failure/loop amplification |
| **`ASI09`** | Human-Agent Trust Exploitation | **Mitigated (UX)** | Output reframed as a human `Review:` prompt (advisory triage, not auto-block) | Social engineering inside persuasive skill descriptions |
| **`ASI10`** | Rogue Agents | **Out of scope** | N/A | Runtime behavioral drift and log evasion |

---

## 3. Why Update Deltas + Intent Triage Still Matter

Consistent with `arXiv:2604.02837`:
1. **Single-approval persistent trust** makes silent permission expansion during updates a structural risk. This is `pathdelta`'s core `before` vs. `after` delta focus.
2. **Unenforced capability declarations** prevent users from knowing whether scripts exceed the behavior stated in `SKILL.md`. This motivates the optional Tier 2 `--with-ollama` intent-vs-capability triage.

For comprehensive production security scanning (especially `ASI01`, `ASI04`, and runtime enforcement), pair or replace `pathdelta` with dedicated scanners (e.g., NVIDIA `SkillSpector`, Snyk Agent Scan) and sandboxing.
