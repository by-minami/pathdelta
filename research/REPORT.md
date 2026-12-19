# Agent Skill Repository Structure Survey: Report

- **Collected**: `2026-12-19T05:09:44.468327+00:00`
- **Raw collected**: `384` unique public GitHub repositories
- **Excluded (non-exact `SKILL.md` basename)**: `14` (`11` case variants: `skill.md` × 9, `Skill.md` × 2; `3` unrelated filenames: `eval-5.with-skill.md`, `testing-your-skill.md`, `TASK_SKILL.md`)
- **Clean analyzed sample**: `n = 370` unique public GitHub repositories
- **Random seed**: `20261219`
- **Rule**: Max 1 skill directory per repository (forks & archived excluded); exact basename `SKILL.md` filter applied. See [`PROTOCOL.md`](./PROTOCOL.md) for methodology and threats to validity.

## 1. Overall Results (with 95% Wilson Confidence Intervals)

| Feature | Count / n | Proportion | 95% CI (Wilson) |
| :--- | ---: | ---: | ---: |
| `SKILL.md` only (single file) | 92 / 370 | 24.9% | [20.7%, 29.5%] |
| Markdown/references only (no scripts, no `*mcp*.json`) | 205 / 370 | 55.4% | [50.3%, 60.4%] |
| Has `scripts/`-like directory | 134 / 370 | 36.2% | [31.5%, 41.2%] |
| Has `references/`/`docs/`/`assets/` etc. | 168 / 370 | 45.4% | [40.4%, 50.5%] |
| Has Python (`.py`) | 94 / 370 | 25.4% | [21.2%, 30.1%] |
| Has JS/TS (`.js`, `.mjs`, `.cjs`, `.ts`) | 45 / 370 | 12.2% | [9.2%, 15.9%] |
| Has Shell (`.sh`, `.bash`, `.ps1`) | 76 / 370 | 20.5% | [16.7%, 24.9%] |
| Has `*mcp*.json` | 4 / 370 | 1.1% | [0.4%, 2.7%] |

## 2. Breakdown by Repository Star Tier

| Star Tier | n | `scripts/` dir | `.py` | JS/TS | Shell | `*mcp*.json` | MD/refs only |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0` | 86 | 16.3% (14) | 7.0% (6) | 8.1% (7) | 7.0% (6) | 0.0% (0) | 81.4% (70) |
| `1-9` | 69 | 21.7% (15) | 15.9% (11) | 7.2% (5) | 15.9% (11) | 2.9% (2) | 72.5% (50) |
| `10-99` | 152 | 46.7% (71) | 33.6% (51) | 12.5% (19) | 27.0% (41) | 0.7% (1) | 41.4% (63) |
| `100+` | 63 | 54.0% (34) | 41.3% (26) | 22.2% (14) | 28.6% (18) | 1.6% (1) | 34.9% (22) |

## 3. Breakdown by Skill Placement (Standalone Root vs. Nested / Monorepo)

| Placement | n | `scripts/` dir | `.py` | JS/TS | Shell | `*mcp*.json` | MD/refs only |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Root (`./SKILL.md`) | 209 | 54.5% (114) | 38.8% (81) | 20.1% (42) | 33.0% (69) | 1.9% (4) | 31.6% (66) |
| Nested (`.../SKILL.md`) | 161 | 12.4% (20) | 8.1% (13) | 1.9% (3) | 4.3% (7) | 0.0% (0) | 86.3% (139) |

## 4. Stratum Sample Counts

| Stratum | Candidate Pool (unique) | Sampled (`n`) |
| :--- | ---: | ---: |
| `size_0_1000` | 153 | 68 |
| `size_1001_3000` | 188 | 75 |
| `size_3001_8000` | 184 | 76 |
| `size_8001_20000` | 192 | 77 |
| `size_20001_plus` | 187 | 74 |

## 5. Interpretation Notes

- Use the 95% confidence intervals (not just point estimates) when making design trade-offs.
- Compare `100+` stars and `nested` rows against the overall sample to see whether widely adopted / monorepo skills differ from solo experimental repos.
