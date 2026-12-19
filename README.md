# PathDelta

PathDelta is a lightweight, deterministic Python CLI that compares **before vs. after** Agent Skill versions (normalized JSON snapshots, `mcp.json` configs, or full skill directories) and highlights **newly reachable capability combinations** introduced by an update.

- **New to Agent Skills?** Read **[`docs/SKILL_BASICS.md`](docs/SKILL_BASICS.md)** (JP — structure, provider differences, real-world patterns, and indirect prompt injection risks).
- **Empirical survey (`n = 370` public GitHub repos, 95% Wilson CIs):** **[`research/REPORT.md`](research/REPORT.md)** and **[`research/PROTOCOL.md`](research/PROTOCOL.md)**.

```mermaid
flowchart LR
    A["Skill before\n(SKILL.md / scripts / mcp.json)"] --> C["scanner.py / mcp.py / io.py\n(plain-text extraction, never executed)"]
    B["Skill after\n(SKILL.md / scripts / mcp.json)"] --> C
    C --> D["engine.py + rules.py\n(deterministic delta rules)"]
    D --> E["CLI Review Prompt\n(text / JSON)"]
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
| **PathDelta** | **Zero-network, deterministic capability *delta* review**: surfacing newly unlocked permission pairs between versions to prompt human review |

## Development Setup

Requires Python 3.11 or newer (stdlib only — zero runtime dependencies).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Run tests:

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

## CLI Usage

Compare two **skill directories** (`SKILL.md`, script files, and `*mcp*.json`; read strictly as plain text, never executed):

```powershell
pathdelta compare-dir path\to\skill_before path\to\skill_after
pathdelta compare-dir path\to\skill_before path\to\skill_after --format json
```

Compare two **normalized capability snapshots**:

```powershell
pathdelta compare examples\before.json examples\after.json
pathdelta compare examples\before.json examples\after.json --format json
```

Compare two **`mcp.json`** configuration files:

```powershell
pathdelta compare-mcp examples\mcp_before.json examples\mcp_after.json
```

## Evaluation & Real-World Trial

### 1. Deterministic Engine Suite (`evals/run_eval.py`)
12 pre-normalized snapshot cases (7 new attack paths, 5 safe/regression cases): **12 / 12 PASS** (Precision 100%, Recall 100%, FPR 0%, avg latency ~0.005 ms). *This verifies rule engine correctness only—not real-world heuristic accuracy.*

### 2. Synthetic Folder-Scan Eval (`evals/run_dir_eval.py`)
8 folder-based cases including intentional false-positive and false-negative traps:

| Metric | Baseline (with `https?://`) | After `network_write` fix |
| :--- | ---: | ---: |
| Cases passed | 6 / 8 | **8 / 8** |
| Precision | 80.0% | **100.0%** |
| Recall | 80.0% | **100.0%** |
| False Positive Rate | 33.3% | **0.0%** |

### 3. Unseen Real-World Trials (`n = 15` and `n = 40`)
Running the scanner on unseen public GitHub skills revealed the **real-world limits of regex heuristics**:

- **Trial 1 (`research/real_scan_trial_15.json`, `n = 15`)**:
  - `slowmist/misttrack-skills` (38★) legitimately reads `MISTTRACK_API_KEY` and calls `requests.get(BASE_URL)`, yet triggered `credential_exfiltration [critical]`.
  - Documentation examples in `README.md` (`fetch("/todos")`) and explanatory `.md` files caused false positives.
  - *Fixes*: restricted Markdown scanning to `SKILL.md` only (skipping `README.md` and other `.md` files), removed `requests.get`/`httpx.get` from `network_write`, and added a human `Review:` prompt to CLI output.
- **Trial 2 (`research/real_scan_trial_40.json`, `n = 40`, zero overlap with Trial 1)**:
  - **9 / 40 (22.5%)** triggered attack-path alerts—and **all 9** were benign/intended uses:
    1. Generic env vars (`process.env.ProgramFiles`, `SKILLS_CLI_VERSION`, `rsync --exclude .env`) matched `credential_read`.
    2. Localhost health checks (`127.0.0.1`), `socket` lockfiles, and `request.socket` matched `network_write`.
    3. Ordinary CLI argument checks (`sys.argv`) matched `untrusted_input`.
    4. Code comments (`// ... subprocess`) and Markdown negations (`Do NOT use for: webhook`) matched literally.
  - *Fixes*: skipped code comments & negation lines, restricted `env` matching to secret-like key names, excluded localhost/loopback from `network_write`, and dropped `sys.argv` from `untrusted_input`.
  - *Re-check on the recorded evidence lines*: alerts dropped from **9 / 40 (22.5%) -> 1 / 40 (2.5%)** (the single remaining trigger is `op7418/Claude-to-IM-skill`, 2,904★, which genuinely reads `ANTHROPIC_API_KEY` and calls Telegram via `curl`—an actual candidate worth human review). *Note: this re-check re-filters previously recorded evidence lines, not a full fresh re-download of all 40 repos.*

## Fundamental Lesson: Why Regex Always Plays Whack-a-Mole

Every trial surfaced a new class of false positive because **regex reads text, not meaning, data flow, or intent**:
- It cannot tell whether `API_KEY` actually flows into an outbound `curl` call (taint analysis / AST is needed).
- It cannot tell whether sending data to Telegram is the user's intended feature or an attack (intent vs. capability gap).

That is why PathDelta stays honest as a **zero-dependency capability-delta review tool**—not a claim of complete security detection.

## Honest Limitations

- **Heuristics are not proofs**: Regex matching cannot replace AST analysis, taint tracking, or runtime sandboxing. It will miss obfuscated code, aliases, or behaviors hidden in external packages.
- **Only 4 MVP rules**: The current ruleset is a minimal starting set, not a full OWASP Agentic Top 10 taxonomy.
- **No automatic intent verification**: PathDelta tells you *what capability combination appeared*; deciding whether it is legitimate remains a human review step.
- **Indirect Prompt Injection**: PathDelta itself reads files strictly as plain text and is not vulnerable to prompt injection; however, passing untrusted `SKILL.md` content directly to an LLM requires strict tool-less isolation (see [`docs/SKILL_BASICS.md`](docs/SKILL_BASICS.md)).
