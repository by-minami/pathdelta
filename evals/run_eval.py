from __future__ import annotations

import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pathdelta.engine import compare_snapshots
from pathdelta.io import parse_snapshot
from pathdelta.mcp import parse_mcp_config
from pathdelta.models import Snapshot


def _evaluate_cases(
    cases_path: Path,
    loader: Callable[[Any, str], Snapshot],
) -> dict[str, object]:
    cases = json.loads(cases_path.read_text(encoding="utf-8"))

    tp = fp = fn = tn = 0
    rows: list[dict[str, object]] = []
    total_ms = 0.0

    for case in cases:
        before = loader(case["before"], "before")
        after = loader(case["after"], "after")
        expected = set(case["expected_finding_ids"])

        start = time.perf_counter()
        findings = compare_snapshots(before, after)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        total_ms += elapsed_ms

        actual = {finding.id for finding in findings}
        case_tp = len(actual & expected)
        case_fp = len(actual - expected)
        case_fn = len(expected - actual)
        if not expected and not actual:
            tn += 1

        tp += case_tp
        fp += case_fp
        fn += case_fn

        rows.append(
            {
                "id": case["id"],
                "expected": sorted(expected),
                "actual": sorted(actual),
                "passed": actual == expected,
                "elapsed_ms": elapsed_ms,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    safe_cases = sum(1 for c in cases if not c["expected_finding_ids"])
    fp_cases = sum(1 for r in rows if not r["expected"] and r["actual"])
    fpr = fp_cases / safe_cases if safe_cases else 0.0

    return {
        "total_cases": len(cases),
        "passed_cases": sum(1 for r in rows if r["passed"]),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fpr,
        "avg_latency_ms": total_ms / len(cases) if cases else 0.0,
        "rows": rows,
    }


def run_eval(cases_path: Path) -> dict[str, object]:
    return _evaluate_cases(cases_path, lambda data, _label: parse_snapshot(data))


def run_mcp_eval(cases_path: Path) -> dict[str, object]:
    return _evaluate_cases(cases_path, lambda data, label: parse_mcp_config(data, version=label))


def format_markdown(result: dict[str, object], *, title: str = "Eval Summary") -> str:
    lines = [
        f"### {title}",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Cases passed | {result['passed_cases']} / {result['total_cases']} |",
        f"| Precision (finding-level) | {result['precision']:.1%} |",
        f"| Recall (finding-level) | {result['recall']:.1%} |",
        f"| F1 Score | {result['f1']:.1%} |",
        f"| False Positive Rate (safe cases) | {result['fpr']:.1%} |",
        f"| Avg latency / case | {result['avg_latency_ms']:.3f} ms |",
        "",
        "| Case | Expected | Actual | Result |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for row in result["rows"]:  # type: ignore[union-attr]
        expected = ", ".join(row["expected"]) or "(none)"
        actual = ", ".join(row["actual"]) or "(none)"
        status = "PASS" if row["passed"] else "FAIL"
        lines.append(f"| `{row['id']}` | {expected} | {actual} | {status} |")
    return "\n".join(lines)


def main() -> int:
    eval_dir = Path(__file__).parent
    snapshot_result = run_eval(eval_dir / "cases.json")
    mcp_result = run_mcp_eval(eval_dir / "mcp_cases.json")
    print(format_markdown(snapshot_result, title="Snapshot Delta Eval Summary (synthetic)"))
    print()
    print(format_markdown(mcp_result, title="MCP Extraction + Delta Eval Summary (synthetic)"))
    ok = (
        snapshot_result["passed_cases"] == snapshot_result["total_cases"]
        and mcp_result["passed_cases"] == mcp_result["total_cases"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
