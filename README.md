# PathDelta

PathDelta is a small Python CLI that compares two normalized capability snapshots for an AI Agent Skill and reports newly reachable security attack paths introduced by an update.

## Development Setup

PathDelta requires Python 3.11 or newer.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
```

Run tests:

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

Run the CLI:

```powershell
pathdelta compare examples\before.json examples\after.json
pathdelta compare examples\before.json examples\after.json --format json
```

## Scope

The MVP intentionally does not scan source files, call an LLM, use a network service, provide a UI, or persist data. It only compares normalized local JSON snapshots against a deterministic static ruleset.
