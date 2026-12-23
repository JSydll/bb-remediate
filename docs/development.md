# Development

## Setup

Documentation tools require Python 3.11 or newer.

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -e ".[test,docs]"
```

## Checks

```bash
./scripts/run_check.sh     # ruff format, ruff check, unit + integration tests
pytest                     # tests only
zensical serve             # preview docs
zensical build --strict    # CI docs check
```

CI runs the checks on every push and PR; docs deploy from `main`.

## Conventions

- Every Python file starts with a short module docstring; public functions
  and methods have concise Google-style docstrings.
- Comments only for non-obvious intent.
- Break long methods into small private ones with speaking names.
- Keep workflow logic deterministic; isolate Git, BitBake, AI tools and other
  integrations in `adapters`.
- Inject collaborators via constructors.
- Add `Protocol`s only for externally supplied or intentionally extensible
  interfaces; mock internal collaborators.

## Testing

- Use `Mock(spec=...)` or autospec so interface changes fail loudly.
- Prefer fixtures, `tmp_path` and `monkeypatch` for filesystem and environment isolation.
- Unit tests live in `tests/unit`, integration tests in `tests/integration`.
- Integration tests are grouped into `core/`, `assess/` and `patch/`, with end-to-end workflows at the integration root; see the [test plan](https://github.com/JSydll/bb-remediate/blob/main/tests/integration_test_plan.md). Shared fixtures and individual fakes live in `tests/integration/helpers/`. `FakeGit` models a shared origin, per-workspace clones, rebase/merge conflicts and push rules; use `git.fail(op, ...)` and `pull_requests.creation_failures` to inject failures.

## Extending

- **New agent CLI:** implement the agent interface in `adapters/agents`, register it in `create_agent_cli`, extend the schema enum.
- **New PR backend:** add it to `adapters/pullrequest_backend` and the schema enum.
- **New patch strategy:** implement `RevisionStrategy` (evaluate, then execute), inject it in `cli._create_remediator`, add the name to the schema.
- **Config key:** update `workflow_config.py`, `workflow_config.yaml`, `examples/workflow.yaml` and [Usage](usage.md).

## Contributing

Open an issue or pull request. Keep changes focused, tested and covered by
the checks above. Design notes live in `IMPLEMENTATION.md` files next to the code.
