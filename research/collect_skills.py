from __future__ import annotations

import json
import random
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

SEED = 20261219
TARGET_TOTAL = 384
STRATA: list[tuple[str, str]] = [
    ("size_0_1000", "filename:SKILL.md size:0..1000"),
    ("size_1001_3000", "filename:SKILL.md size:1001..3000"),
    ("size_3001_8000", "filename:SKILL.md size:3001..8000"),
    ("size_8001_20000", "filename:SKILL.md size:8001..20000"),
    ("size_20001_plus", "filename:SKILL.md size:>20000"),
]
SCRIPT_DIRS = frozenset({"scripts", "script", "bin", "tools"})
REF_DIRS = frozenset({"references", "reference", "docs", "assets", "resources", "templates"})
PY_EXTS = frozenset({".py"})
JS_TS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts"})
SH_EXTS = frozenset({".sh", ".bash", ".ps1"})

OUT_DIR = Path(__file__).resolve().parent


def gh_api_json(endpoint: str, retries: int = 3) -> dict | list:
    for attempt in range(retries):
        res = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )
        if res.returncode == 0:
            return json.loads(res.stdout)
        stderr = res.stderr.strip()
        if "rate limit" in stderr.lower() or "403" in stderr:
            time.sleep(10 * (attempt + 1))
            continue
        if attempt == retries - 1:
            raise RuntimeError(f"gh api failed ({endpoint}): {stderr}")
        time.sleep(1.5)
    raise RuntimeError(f"Exhausted retries for {endpoint}")


def fetch_stratum_candidates(stratum_name: str, query: str) -> list[dict[str, str]]:
    encoded = quote(query, safe="")
    items: list[dict[str, str]] = []
    for page in (1, 2):
        endpoint = f"search/code?q={encoded}&per_page=100&page={page}"
        try:
            data = gh_api_json(endpoint)
        except Exception as exc:
            print(f"[warn] search failed for {stratum_name} p{page}: {exc}", flush=True)
            break
        batch = data.get("items", []) if isinstance(data, dict) else []
        if not batch:
            break
        for it in batch:
            repo = it["repository"]["full_name"]
            path = it["path"]
            items.append({"stratum": stratum_name, "repo": repo, "path": path})
        time.sleep(2.5)  # Respect Search API 30 req/min limit
    return items


def inspect_candidate(cand: dict[str, str]) -> dict | None:
    repo = cand["repo"]
    path = cand["path"]
    stratum = cand["stratum"]

    try:
        repo_meta = gh_api_json(f"repos/{repo}")
        if not isinstance(repo_meta, dict):
            return None
        if repo_meta.get("fork") or repo_meta.get("archived") or repo_meta.get("private"):
            return None
    except Exception:
        return None

    skill_dir = str(Path(path).parent).replace("\\", "/")
    is_root = skill_dir == "."
    api_path = f"repos/{repo}/contents" if is_root else f"repos/{repo}/contents/{quote(skill_dir, safe='/')}"

    try:
        entries = gh_api_json(api_path)
        if not isinstance(entries, list):
            return None
    except Exception:
        return None

    names = [str(e.get("name", "")) for e in entries]
    types = {str(e.get("name", "")): str(e.get("type", "")) for e in entries}
    lower_names = [n.lower() for n in names]

    has_scripts_dir = any(ln in SCRIPT_DIRS and types.get(n) == "dir" for ln, n in zip(lower_names, names))
    has_refs_dir = any(ln in REF_DIRS and types.get(n) == "dir" for ln, n in zip(lower_names, names))
    has_mcp_json = any("mcp" in ln and ln.endswith(".json") for ln in lower_names)
    has_py = any(ln.endswith(tuple(PY_EXTS)) for ln in lower_names)
    has_js_ts = any(ln.endswith(tuple(JS_TS_EXTS)) for ln in lower_names)
    has_sh = any(ln.endswith(tuple(SH_EXTS)) for ln in lower_names)

    script_exts: set[str] = set()
    if has_scripts_dir:
        for e in entries:
            e_name = str(e.get("name", ""))
            if e.get("type") == "dir" and e_name.lower() in SCRIPT_DIRS:
                sub_path = str(e.get("path", ""))
                try:
                    sub = gh_api_json(f"repos/{repo}/contents/{quote(sub_path, safe='/')}")
                    if isinstance(sub, list):
                        for se in sub:
                            se_name = str(se.get("name", ""))
                            ext = Path(se_name).suffix.lower()
                            if ext:
                                script_exts.add(ext)
                except Exception:
                    pass

    has_py = has_py or bool(script_exts & PY_EXTS)
    has_js_ts = has_js_ts or bool(script_exts & JS_TS_EXTS)
    has_sh = has_sh or bool(script_exts & SH_EXTS)

    only_skill_md = len(names) == 1 and lower_names[0] == "skill.md"
    only_md_or_refs = not (has_scripts_dir or has_py or has_js_ts or has_sh or has_mcp_json)

    stars = int(repo_meta.get("stargazers_count") or 0)
    if stars == 0:
        star_tier = "0"
    elif stars <= 9:
        star_tier = "1-9"
    elif stars <= 99:
        star_tier = "10-99"
    else:
        star_tier = "100+"

    return {
        "stratum": stratum,
        "repo": repo,
        "repo_url": f"https://github.com/{repo}",
        "skill_path": path,
        "skill_dir": skill_dir,
        "placement": "root" if is_root else "nested",
        "stars": stars,
        "star_tier": star_tier,
        "pushed_at": repo_meta.get("pushed_at"),
        "default_branch": repo_meta.get("default_branch"),
        "entry_count": len(names),
        "only_skill_md": only_skill_md,
        "only_md_or_refs": only_md_or_refs,
        "has_scripts_dir": has_scripts_dir,
        "has_refs_dir": has_refs_dir,
        "has_mcp_json": has_mcp_json,
        "has_py": has_py,
        "has_js_ts": has_js_ts,
        "has_sh": has_sh,
        "script_exts": sorted(script_exts),
    }


def main() -> int:
    rng = random.Random(SEED)
    started_at = datetime.now(timezone.utc).isoformat()
    print(f"Collecting stratified candidates (seed={SEED}, target={TARGET_TOTAL})...", flush=True)

    seen_repos: set[str] = set()
    stratum_pools: dict[str, list[dict[str, str]]] = {}

    for stratum_name, query in STRATA:
        raw_items = fetch_stratum_candidates(stratum_name, query)
        dedup: list[dict[str, str]] = []
        for it in raw_items:
            if it["repo"] in seen_repos:
                continue
            seen_repos.add(it["repo"])
            dedup.append(it)
        rng.shuffle(dedup)
        stratum_pools[stratum_name] = dedup
        print(f"  {stratum_name}: {len(raw_items)} hits -> {len(dedup)} unique repos", flush=True)

    # Round-robin quota targets across strata for balanced sample
    base_quota = TARGET_TOTAL // len(STRATA)
    remainder = TARGET_TOTAL % len(STRATA)
    quotas = {
        name: base_quota + (1 if idx < remainder else 0)
        for idx, (name, _) in enumerate(STRATA)
    }

    collected: list[dict] = []
    used_repos: set[str] = set()

    def fill_from_pool(pool: list[dict[str, str]], need: int) -> list[dict]:
        found: list[dict] = []
        batch_size = 16
        idx = 0
        while len(found) < need and idx < len(pool):
            chunk = [c for c in pool[idx : idx + batch_size] if c["repo"] not in used_repos]
            idx += batch_size
            if not chunk:
                continue
            with ThreadPoolExecutor(max_workers=4) as ex:
                futs = {ex.submit(inspect_candidate, c): c for c in chunk}
                for fut in as_completed(futs):
                    res = fut.result()
                    if res is not None and res["repo"] not in used_repos:
                        used_repos.add(res["repo"])
                        found.append(res)
                        if len(found) >= need:
                            break
        return found

    # First pass: stratum quotas
    for stratum_name, _ in STRATA:
        need = quotas[stratum_name]
        got = fill_from_pool(stratum_pools[stratum_name], need)
        collected.extend(got)
        print(f"  collected {stratum_name}: {len(got)}/{need} (total={len(collected)})", flush=True)

    # Top-up pass if any stratum fell short due to forks/archived repos
    if len(collected) < TARGET_TOTAL:
        leftover: list[dict[str, str]] = []
        for stratum_name, _ in STRATA:
            leftover.extend([c for c in stratum_pools[stratum_name] if c["repo"] not in used_repos])
        rng.shuffle(leftover)
        need = TARGET_TOTAL - len(collected)
        got = fill_from_pool(leftover, need)
        collected.extend(got)
        print(f"  top-up collected: {len(got)}/{need} (total={len(collected)})", flush=True)

    out_jsonl = OUT_DIR / "raw_samples.jsonl"
    with out_jsonl.open("w", encoding="utf-8") as f:
        for row in collected:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    meta = {
        "seed": SEED,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "target_total": TARGET_TOTAL,
        "collected_total": len(collected),
        "strata": [{"name": n, "query": q, "unique_pool": len(stratum_pools[n])} for n, q in STRATA],
    }
    (OUT_DIR / "run_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Done! Saved {len(collected)} records to {out_jsonl}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
