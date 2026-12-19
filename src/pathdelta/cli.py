from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .engine import compare_snapshots
from .io import PathDeltaError, load_snapshot, render_json, render_text, write_output
from .mcp import load_mcp_snapshot
from .scanner import scan_skill_dir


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
        output = render_json(before, after, findings) if args.format == "json" else render_text(findings)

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
