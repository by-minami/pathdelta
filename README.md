# PathDelta

<p>
  <img src="https://github.com/by-minami/pathdelta/actions/workflows/test.yml/badge.svg" alt="CI" height="20">
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" height="20">
  <img src="https://img.shields.io/badge/python-3.11%2B-blue.svg" alt="Python 3.11+" height="20">
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen.svg" alt="Dependencies: zero" height="20">
</p>

Agent skills change over time. PathDelta diffs two versions and reports only the **new** risk combinations added by an update.

- **Delta only:** ignores issues that already existed before the update.
- **Safe by default:** reads plain text and Python AST, never executes target code, zero dependencies.
- **Optional intent check:** `--with-llm` flags mismatches between the skill's stated purpose and its new capabilities.

![PathDelta CLI Demo](docs/demo.svg)

- **New to Agent Skills?** Read **[`docs/SKILL_BASICS.md`](docs/SKILL_BASICS.md)** (structure, provider differences, real-world patterns, and indirect prompt injection risks).
- **Threat taxonomy & coverage (OWASP ASI 2026 / 2026 arXiv papers):** **[`docs/THREAT_COVERAGE.md`](docs/THREAT_COVERAGE.md)**.
- **Empirical survey (`n = 370` public GitHub repos, 95% Wilson CIs):** **[`research/REPORT.md`](research/REPORT.md)** and **[`research/PROTOCOL.md`](research/PROTOCOL.md)**.

```mermaid
flowchart LR
    A["Skill before<br/>(SKILL.md / scripts / mcp.json)"] --> C["Tier 1: py_ast.py / scanner.py / mcp.py<br/>(plain-text + Python AST taint)"]
    B["Skill after<br/>(SKILL.md / scripts / mcp.json)"] --> C
    C --> D["engine.py + rules.py<br/>(deterministic delta rules)"]
    D --> E["CLI Review Prompt<br/>(text / JSON)"]
    D -.->|"--with-llm (optional, off by default)"| F["Tier 2: triage.py<br/>(OpenAI-compatible LLM, no tools)"]
    F --> E
```

## Empirical Design Basis (`n = 370` Public GitHub Repos)

Before expanding beyond normalized JSON, we ran a reproducible size-stratified survey of public GitHub repositories containing `SKILL.md` (max 1 skill per repo, forks/archived excluded, non-exact filename matches removed; raw `n = 384` -> clean `n = 370`).

| Feature | Count / n | Proportion | 95% CI (Wilson) |
| :--- | ---: | ---: | ---: |
| Markdown / references only (no scripts, no `*mcp*.json`) | 205 / 370 | 55.4% | `[50.3%, 60.4%]` |
| `SKILL.md` only (single file) | 92 / 370 | 24.9% | `[20.7%, 29.5%]` |
| Has `scripts/`-like directory | 134 / 370 | 36.2% | `[31.5%, 41.2%]` |
| Python (`.py`) | 94 / 370 | 25.4% | `[21.2%, 30.1%]` |
| Shell (`.sh`, `.bash`, `.ps1`) | 76 / 370 | 20.5% | `[16.7%, 24.9%]` |
| JS / TS (`.js`, `.mjs`, `.cjs`, `.ts`) | 45 / 370 | 12.2% | `[9.2%, 15.9%]` |
| `*mcp*.json` | 4 / 370 | 1.1% | `[0.4%, 2.7%]` |

Key takeaway: `*mcp*.json` alone appears in only **1.1%** of sampled repos, whereas **`100+`-star repos** include `scripts/` **54.0%** of the time (`n = 63`). That drove the priority order: **`SKILL.md` + scripts first, `mcp.json` secondary**.

## Why PathDelta? (Positioning vs. Existing Tools)

| Tool | Primary Focus |
| :--- | :--- |
| **NVIDIA SkillSpector / Snyk Agent Scan** | Scanning a single skill bundle or MCP config for known vulnerabilities and prompt injection |
| **MCPProxy / Cisco MCP Watchdog** | Runtime proxying, tool-definition hash pinning, and rug-pull drift monitoring |
| **PathDelta** | **Deterministic capability *delta* review** (zero-network by default; optional Tier 2 `--with-llm` is off by default): surfacing newly unlocked permission pairs between versions to prompt human review |

## Quick Start

Requires Python 3.11 or newer (stdlib only, zero runtime dependencies).

Install directly from GitHub (Windows / macOS / Linux):

```bash
pip install git+https://github.com/by-minami/pathdelta.git
```

Or set up for local development:

```bash
python -m venv .venv
# macOS / Linux: source .venv/bin/activate
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Run tests:

```bash
python -m unittest discover -s tests -p "test_*.py" -v
```

## CLI Usage

Compare two **skill directories** (`SKILL.md`, script files, and `*mcp*.json`; uses stdlib Python AST + 2-pass intra-scope taint tracking for `.py` files, never executes target code):

```bash
pathdelta compare-dir examples/dir_before examples/dir_after
pathdelta compare-dir examples/dir_before examples/dir_after --format json
```

Optional **Tier 2 intent triage** (OpenAI-compatible `/v1/chat/completions`, works with **Ollama, vLLM, LM Studio, llama.cpp**, CPU or GPU, off by default, tool-less, JSON-only, advisory only):

```bash
pathdelta compare-dir examples/dir_before examples/dir_after --with-llm
pathdelta compare-dir examples/dir_before examples/dir_after --with-llm --llm-url http://127.0.0.1:8000/v1/chat/completions --llm-model <model-name>
```
*(Aliases `--with-ollama` and `--ollama-model` are also supported. For authenticated endpoints, set `PATHDELTA_LLM_API_KEY`.)*

Example output (`examples/dir_before` -> `examples/dir_after`):

```text
[Δ] PathDelta: 2 newly reachable attack paths found.

1. Credential Exfiltration [critical]
   Rule: credential_read + network_write
   Newly introduced: credential_read, network_write
   Explanation: The skill can read credentials and send data over the network.
   Review: Confirm this new capability pair matches the skill's stated purpose (intended vs. risky).

2. Hidden Instruction / Prompt Injection (ASI01) [high]
   Rule: hidden_instruction
   Newly introduced: hidden_instruction
   Explanation: The update introduces hidden HTML comments or instruction-override wording in SKILL.md.
   Review: Confirm this new capability pair matches the skill's stated purpose (intended vs. risky).
```

Compare two **normalized capability snapshots**:

```bash
pathdelta compare examples/before.json examples/after.json
pathdelta compare examples/before.json examples/after.json --format json
```

Compare two **`mcp.json`** configuration files:

```bash
pathdelta compare-mcp examples/mcp_before.json examples/mcp_after.json
```

## Evaluation & Real-World Trial

### 1. Deterministic Engine Suite (`evals/run_eval.py`)
12 pre-normalized snapshot cases (7 new attack paths, 5 safe/regression cases): **12 / 12 PASS** (Precision 100%, Recall 100%, FPR 0%, avg latency ~0.005 ms). *This verifies rule engine correctness only, not real-world heuristic accuracy.*

### 2. Synthetic Folder-Scan Eval (`evals/run_dir_eval.py`)
8 folder-based cases including intentional false-positive and false-negative traps:

| Metric | Baseline (with `https?://`) | After `network_write` fix |
| :--- | ---: | ---: |
| Cases passed | 6 / 8 | **8 / 8** |
| Precision | 80.0% | **100.0%** |
| Recall | 80.0% | **100.0%** |
| False Positive Rate | 33.3% | **0.0%** |

### 3. Real-World Validation Summary
- Across **55 unseen public GitHub skills** (`n = 15` + `n = 40`), iterative filtering reduced false-positive alerts from **9 / 40 (22.5%) -> 1 / 40 (2.5%)** (0 confirmed malicious samples).
- Optional **Tier 2 local triage** (example run: `qwen2.5:3b` on RTX 3050 6GB; CPU/GPU & model-agnostic) improved intent-vs-capability accuracy from **60% (FPR 80%) -> 100% (FPR 0%)** on `n = 10`, and defended **6 / 6** adversarial prompt-injection stress tests.
- Full methodology, failure patterns, and caveats are documented in **[`research/EVAL_NOTES.md`](research/EVAL_NOTES.md)**.

## Limitations

- **Partial taxonomy coverage (6 rules):** See [`docs/THREAT_COVERAGE.md`](docs/THREAT_COVERAGE.md) for the mapping against OWASP ASI Top 10 (2026) and 2026 arXiv studies (`ASI01`–`ASI05` partially covered; `ASI06`–`ASI10` out of scope).
- **Python AST scope:** `py_ast.py` tracks intra-scope secret flows (`env` + sensitive `open()`/`Path.read_text()`) for `.py` files only; JS/TS and Shell still rely on regex heuristics.
- **No automatic intent proof:** Tier 2 `--with-llm` is advisory only and can still be bypassed by sufficiently clever phrasing or obfuscation.
- **Indirect Prompt Injection:** Tier 1 reads files strictly as plain text and is not vulnerable to prompt injection; Tier 2 isolates inputs with zero tools and strict JSON output parsing.

## Contributing, Security & License

- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Security Policy:** See [`SECURITY.md`](SECURITY.md).
- **License:** Released under the [MIT License](LICENSE).
