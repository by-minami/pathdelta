# Contributing

Thank you for your interest in improving `pathdelta`.

## Development Setup

`pathdelta` requires Python 3.11+ and has **zero runtime dependencies** (stdlib only).

```bash
python -m venv .venv
# macOS / Linux: source .venv/bin/activate
# Windows (PowerShell): .\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

## Running Tests & Evals

```bash
# Unit & integration tests (with PYTHONPATH=src if not installed editable)
PYTHONPATH=src python -m unittest discover -s tests -p "test_*.py" -v

# Deterministic snapshot eval
PYTHONPATH=src python evals/run_eval.py

# Synthetic folder-scan eval
PYTHONPATH=src python evals/run_dir_eval.py
```

## Guidelines

1. Keep runtime dependencies at **zero** unless there is a compelling, widely agreed need.
2. Never execute untrusted target scripts inside scanners.
3. Add or update unit tests and evals when changing extraction rules or AST logic.
4. Be transparent about limitations and false-positive trade-offs.
