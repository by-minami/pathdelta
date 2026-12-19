from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from .engine import compare_snapshots
from .io import PathDeltaError, load_snapshot, render_json, render_text, write_output
from .mcp import load_mcp_snapshot
from .scanner import scan_skill_dir
from .triage import DEFAULT_LLM_URL, DEFAULT_MODEL, extract_stated_purpose, triage_finding


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pathdelta")
    subparsers = parser.add_subparsers(dest="command", required=True)

    compare = subparsers.add_parser("compare", help="compare two normalized capability snapshots")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--format", default="text", choices=("text", "json"))
    compare.add_argument("--output")

    compare_mcp = subparsers.add_parser("compare-mcp", help="compare two mcp.json config files")
    compare_mcp.add_argument("before")
    compare_mcp.add_argument("after")
    compare_mcp.add_argument("--format", default="text", choices=("text", "json"))
    compare_mcp.add_argument("--output")

    compare_dir = subparsers.add_parser("compare-dir", help="compare two skill directories (SKILL.md, scripts, mcp.json)")
    compare_dir.add_argument("before")
    compare_dir.add_argument("after")
    compare_dir.add_argument("--format", default="text", choices=("text", "json"))
    compare_dir.add_argument("--output")
    compare_dir.add_argument(
        "--with-llm",
        "--with-ollama",
        dest="with_llm",
        action="store_true",
        help="run optional Tier 2 intent-vs-capability triage via an OpenAI-compatible endpoint (off by default)",
    )
    compare_dir.add_argument(
        "--llm-model",
        "--ollama-model",
        dest="llm_model",
        default=DEFAULT_MODEL,
        help=f"model name for Tier 2 triage (default: {DEFAULT_MODEL})",
    )
    compare_dir.add_argument(
        "--llm-url",
        default=DEFAULT_LLM_URL,
        help=f"OpenAI-compatible chat completions URL (default: {DEFAULT_LLM_URL}; works with Ollama, vLLM, LM Studio, llama.cpp)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command not in ("compare", "compare-mcp", "compare-dir"):
        parser.error(f"unsupported command '{args.command}'")

    try:
        if args.command == "compare-mcp":
            before = load_mcp_snapshot(args.before, version_label="before")
            after = load_mcp_snapshot(args.after, version_label="after")
        elif args.command == "compare-dir":
            before = scan_skill_dir(args.before, version_label="before")
            after = scan_skill_dir(args.after, version_label="after")
        else:
            before = load_snapshot(args.before)
            after = load_snapshot(args.after)
        findings = compare_snapshots(before, after)
        triage_results: dict[str, dict[str, str]] | None = None
        if args.command == "compare-dir" and args.with_llm and findings:
            purpose = extract_stated_purpose(args.after)
            triage_results = {
                f.id: triage_finding(purpose, f, after, model=args.llm_model, endpoint=args.llm_url)
                for f in findings
            }

        if args.format == "json":
            output = render_json(before, after, findings)
            if triage_results is not None:
                import json as _json
                data = _json.loads(output)
                for item in data["new_attack_paths"]:
                    if item["id"] in triage_results:
                        item["triage"] = triage_results[item["id"]]
                output = _json.dumps(data, indent=2)
        else:
            use_color = (not args.output) and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
            output = render_text(findings, color=use_color)
            if triage_results is not None:
                extra = ["", "Tier 2 Local Triage (advisory only, not an auto-block):"]
                for f in findings:
                    tr = triage_results[f.id]
                    extra.append(f"  - {f.id}: {tr['verdict']} ({tr['reason']})")
                output = output + "\n" + "\n".join(extra)

        if args.output:
            write_output(args.output, output)
        else:
            print(output)
    except PathDeltaError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
