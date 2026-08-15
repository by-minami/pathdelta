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

## Snapshot Format

PathDelta compares two normalized capability snapshots: a `before` snapshot and an `after` snapshot.

```json
{
  "skill_id": "github-agent-skill",
  "version": "0.1.0",
  "capabilities": [
    {
      "id": "credential_read",
      "source": "manual",
      "evidence": "Reads token from environment variable"
    }
  ]
}
```

### Snapshot fields

- `skill_id` is required and identifies the Skill being compared. The `before` and `after` snapshots should refer to the same Skill.
- `version` is required and identifies the version label of each snapshot. PathDelta currently preserves the value as a string and does not compare version ordering.
- `capabilities` is required and is an array. An empty array is valid.

Each capability has a required `id` and optional string fields `source` and `evidence`. Capability IDs use lowercase names with underscores, such as `credential_read` or `network_write`.

Duplicate capability IDs are treated as one capability. Unknown capability IDs are preserved in the snapshot but do not match any attack-path rule until a rule supports them.
