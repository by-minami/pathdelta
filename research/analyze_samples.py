from __future__ import annotations

import json
import math
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
Z_95 = 1.959963984540054

METRICS: list[tuple[str, str]] = [
    ("only_skill_md", "`SKILL.md` only (single file)"),
    ("only_md_or_refs", "Markdown/references only (no scripts, no `*mcp*.json`)"),
    ("has_scripts_dir", "Has `scripts/`-like directory"),
    ("has_refs_dir", "Has `references/`/`docs/`/`assets/` etc."),
    ("has_py", "Has Python (`.py`)"),
    ("has_js_ts", "Has JS/TS (`.js`, `.mjs`, `.cjs`, `.ts`)"),
    ("has_sh", "Has Shell (`.sh`, `.bash`, `.ps1`)"),
    ("has_mcp_json", "Has `*mcp*.json`"),
]


def wilson_ci(k: int, n: int, z: float = Z_95) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def fmt_metric(rows: list[dict], key: str) -> str:
    n = len(rows)
    k = sum(1 for r in rows if r.get(key))
    if n == 0:
        return "0/0 (-)"
    lo, hi = wilson_ci(k, n)
    return f"{k}/{n} ({k/n:.1%}, 95% CI [{lo:.1%}, {hi:.1%}])"


def render_table(rows: list[dict]) -> list[str]:
    lines = [
        "| Feature | Count / n | Proportion | 95% CI (Wilson) |",
        "| :--- | ---: | ---: | ---: |",
    ]
    n = len(rows)
    for key, label in METRICS:
        k = sum(1 for r in rows if r.get(key))
        lo, hi = wilson_ci(k, n)
        pct = (k / n) if n else 0.0
        lines.append(f"| {label} | {k} / {n} | {pct:.1%} | [{lo:.1%}, {hi:.1%}] |")
    return lines


def main() -> int:
    raw_path = OUT_DIR / "raw_samples.jsonl"
    meta_path = OUT_DIR / "run_meta.json"
    raw_rows = [json.loads(line) for line in raw_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    # Filter out false-positive matches from case-insensitive/substring GitHub search (e.g., eval-5.with-skill.md)
    rows = [r for r in raw_rows if Path(r["skill_path"]).name == "SKILL.md"]
    excluded_rows = [r for r in raw_rows if Path(r["skill_path"]).name != "SKILL.md"]

    n = len(rows)
    lines: list[str] = [
        "# Agent Skill Repository Structure Survey — Report",
        "",
        f"- **Collected**: `{meta['finished_at']}`",
        f"- **Raw collected**: `{len(raw_rows)}` unique public GitHub repositories",
        f"- **Excluded (non-exact `SKILL.md` filename noise)**: `{len(excluded_rows)}`",
        f"- **Clean analyzed sample**: `n = {n}` unique public GitHub repositories",
        f"- **Random seed**: `{meta['seed']}`",
        "- **Rule**: Max 1 skill directory per repository (forks & archived excluded); exact basename `SKILL.md` filter applied. See [`PROTOCOL.md`](./PROTOCOL.md) for methodology and threats to validity.",
        "",
        "## 1. Overall Results (with 95% Wilson Confidence Intervals)",
        "",
        *render_table(rows),
        "",
        "## 2. Breakdown by Repository Star Tier",
        "",
        "| Star Tier | n | `scripts/` dir | `.py` | JS/TS | Shell | `*mcp*.json` | MD/refs only |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for tier in ("0", "1-9", "10-99", "100+"):
        sub = [r for r in rows if r["star_tier"] == tier]
        if not sub:
            continue
        def cell(key: str) -> str:
            k = sum(1 for r in sub if r.get(key))
            return f"{k/len(sub):.1%} ({k})"
        lines.append(
            f"| `{tier}` | {len(sub)} | {cell('has_scripts_dir')} | {cell('has_py')} | {cell('has_js_ts')} | {cell('has_sh')} | {cell('has_mcp_json')} | {cell('only_md_or_refs')} |"
        )

    lines.extend([
        "",
        "## 3. Breakdown by Skill Placement (Standalone Root vs. Nested / Monorepo)",
        "",
        "| Placement | n | `scripts/` dir | `.py` | JS/TS | Shell | `*mcp*.json` | MD/refs only |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for placement, label in (("root", "Root (`./SKILL.md`)"), ("nested", "Nested (`.../SKILL.md`)")):
        sub = [r for r in rows if r["placement"] == placement]
        if not sub:
            continue
        def cell(key: str) -> str:
            k = sum(1 for r in sub if r.get(key))
            return f"{k/len(sub):.1%} ({k})"
        lines.append(
            f"| {label} | {len(sub)} | {cell('has_scripts_dir')} | {cell('has_py')} | {cell('has_js_ts')} | {cell('has_sh')} | {cell('has_mcp_json')} | {cell('only_md_or_refs')} |"
        )

    lines.extend([
        "",
        "## 4. Stratum Sample Counts",
        "",
        "| Stratum | Candidate Pool (unique) | Sampled (`n`) |",
        "| :--- | ---: | ---: |",
    ])
    for st in meta["strata"]:
        cnt = sum(1 for r in rows if r["stratum"] == st["name"])
        lines.append(f"| `{st['name']}` | {st['unique_pool']} | {cnt} |")

    lines.extend([
        "",
        "## 5. Interpretation Notes",
        "",
        "- Use the 95% confidence intervals—not just point estimates—when making design trade-offs.",
        "- Compare `100+` stars and `nested` rows against the overall sample to see whether widely adopted / monorepo skills differ from solo experimental repos.",
    ])

    report_path = OUT_DIR / "REPORT.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Report written to {report_path}")
    print("\n".join(lines[:35]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
