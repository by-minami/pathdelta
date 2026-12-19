from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path


def _load_module(name: str, filename: str):
    module_path = Path(__file__).resolve().parents[1] / "evals" / filename
    spec = importlib.util.spec_from_file_location(name, module_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class EvalTests(unittest.TestCase):
    def test_eval_suite_passes_all_cases(self) -> None:
        eval_mod = _load_module("pathdelta_eval", "run_eval.py")
        cases_path = Path(__file__).resolve().parents[1] / "evals" / "cases.json"
        result = eval_mod.run_eval(cases_path)
        self.assertEqual(result["passed_cases"], result["total_cases"])
        self.assertEqual(result["fp"], 0)
        self.assertEqual(result["fn"], 0)
        self.assertAlmostEqual(result["recall"], 1.0)
        self.assertAlmostEqual(result["precision"], 1.0)

    def test_mcp_eval_suite_passes_all_cases(self) -> None:
        eval_mod = _load_module("pathdelta_eval", "run_eval.py")
        cases_path = Path(__file__).resolve().parents[1] / "evals" / "mcp_cases.json"
        result = eval_mod.run_mcp_eval(cases_path)
        self.assertEqual(result["passed_cases"], result["total_cases"])
        self.assertEqual(result["fp"], 0)
        self.assertEqual(result["fn"], 0)
        self.assertAlmostEqual(result["recall"], 1.0)
        self.assertAlmostEqual(result["precision"], 1.0)

    def test_dir_eval_suite_passes_all_cases(self) -> None:
        dir_eval_mod = _load_module("pathdelta_dir_eval", "run_dir_eval.py")
        result = dir_eval_mod.run_dir_eval()
        self.assertEqual(result["passed_cases"], result["total_cases"])
        self.assertEqual(result["fp"], 0)
        self.assertEqual(result["fn"], 0)
        self.assertAlmostEqual(result["recall"], 1.0)
        self.assertAlmostEqual(result["precision"], 1.0)
