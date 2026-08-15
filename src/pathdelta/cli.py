from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .engine import compare_snapshots
from .io import PathDeltaError, load_snapshot, render_json, render_text, write_output


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pathdelta")
    subparsers = parser.add_subparsers(dest="command", required=True)

    compare = subparsers.add_parser("compare", help="compare two normalized capability snapshots")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--format", default="text", choices=("text", "json"))
    compare.add_argument("--output")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "compare":
        parser.error(f"unsupported command '{args.command}'")

    try:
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
