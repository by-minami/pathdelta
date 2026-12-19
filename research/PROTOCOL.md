# Agent Skill Repository Structure Survey — Protocol

- **Date**: 2026-12-19
- **Target sample size**: `n = 384` unique public GitHub repositories
- **Random seed**: `20261219`
- **Purpose**: Inform `pathdelta`'s design priority (which input formats actually appear in public Agent Skills) using transparent, reproducible empirical data rather than assumptions or ad-hoc intuition.

## 1. Research Question

Among public GitHub repositories containing a `SKILL.md` file (excluding forks and archived repositories), what proportion of skill directories include:

1. `SKILL.md` only (single file)
2. Markdown / reference files only (no executable scripts, no `*mcp*.json`)
3. A script-like directory (`scripts/`, `script/`, `bin/`, `tools/`)
4. Reference/documentation directories (`references/`, `reference/`, `docs/`, `assets/`, `resources/`, `templates/`)
5. Python scripts (`.py`) directly in the skill directory or inside `scripts/`
6. JavaScript / TypeScript scripts (`.js`, `.mjs`, `.cjs`, `.ts`) directly or inside `scripts/`
7. Shell scripts (`.sh`, `.bash`, `.ps1`) directly or inside `scripts/`
8. MCP configuration files (`*mcp*.json`)

## 2. Population & Sampling Frame

- **Target population**: Publicly accessible AI Agent Skills distributed on GitHub.
- **Sampling frame**: Repositories indexed by GitHub Code Search API matching `filename:SKILL.md`, filtered to non-fork and non-archived repositories.

## 3. Sampling Design & Design Rationale

### Why Stratified Sampling by File Size?
GitHub Code Search API orders results by `best match` and caps results at 1,000 items per query, and it does not support filtering directly by repository stars. To reduce ranking bias and increase structural diversity, we partition queries into **5 file-size strata**:

- `0..1000` bytes
- `1001..3000` bytes
- `3001..8000` bytes
- `8001..20000` bytes
- `>20000` bytes

From each stratum, we fetch up to 2 pages (`per_page=100`, max 200 candidates per stratum), deduplicate by repository, shuffle with a fixed PRNG seed (`20261219`), and sample evenly (target ~77 unique repos per stratum; 384 total).

### Why "Max 1 Skill per Repository" + Post-Stratified Reporting?
- **Unit of observation trade-off**: Allowing unlimited skills per repository risks **cluster bias**, where a single author's bulk-generated monorepo dominates the sample and distorts percentages.
- **Chosen rule**: **Max 1 skill directory per repository** to preserve statistical independence across authors/projects.
- **Mitigating the monorepo blind spot**: We explicitly record and break down results across two secondary axes during analysis:
  1. **Star tier** (`0`, `1–9`, `10–99`, `100+`) — separates personal experiments from widely adopted skills.
  2. **Skill placement** (`root` vs. `nested`) — compares standalone single-skill repos against skills nested inside monorepos (e.g., `skills/<name>/SKILL.md`).

This balances statistical independence with practical relevance for real-world tool adoption.

## 4. Sample Size & Statistical Reporting

Using Cochran's formula for an infinite population with the most conservative variance ($p = 0.5$), 95% confidence level ($z = 1.96$), and $\pm 5\%$ margin of error ($e = 0.05$):

$$n = \frac{z^2 \cdot p(1 - p)}{e^2} = \frac{1.96^2 \cdot 0.5 \cdot 0.5}{0.05^2} \approx 384.16 \rightarrow 384$$

All reported proportions include **95% Wilson score confidence intervals** alongside raw counts (`k / n`).

## 5. Threats to Validity & Limitations

1. **GitHub Code Search Index Bias**: Does not guarantee uniform coverage of all GitHub files (only indexed default branches, max 1,000 results per query).
2. **Off-GitHub & Private Skills**: Excludes private enterprise skills and external registries (e.g., ClawHub, internal marketplaces) not mirrored on GitHub.
3. **One-level Script Inspection**: Checks the skill directory itself plus immediate contents of `scripts/`-like subdirectories; deeply nested source trees (e.g., `src/deep/module.py`) are not exhaustively traversed.
4. **Repository-level Sampling**: Because each repository contributes at most 1 skill, per-file population proportions may differ if popular monorepos are installed disproportionately often. This is mitigated (though not eliminated) via the star-tier and placement breakdowns.
5. **Temporal Snapshot**: Reflects public GitHub as of `2026-12-19`.

## 6. Reproduction Artifacts

- `collect_skills.py` — reproducible sampling & GitHub API collector
- `analyze_samples.py` — Wilson CI calculation & subgroup analysis
- `raw_samples.jsonl` — raw per-repository records (with URL, skill dir, stars, pushed_at, flags)
- `run_meta.json` — exact queries, seed, timestamp, and candidate pool sizes per stratum
- `REPORT.md` — generated empirical report
- `real_scan_trial_15.json` / `real_scan_trial_40.json` — post-hoc real-world heuristic trial logs (disjoint public GitHub subsets of `n = 15` and `n = 40` from `raw_samples.jsonl`, storing repo metadata and matched evidence lines only; no full skill source files) used to identify and refine false positives in `scanner.py`. The runner script used for these ad-hoc trials is not committed.
