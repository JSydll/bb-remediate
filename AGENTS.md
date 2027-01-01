# Repository Instructions

## General setup and development approach

- Before running tests, activate the project virtual environment: `source .venv/bin/activate`, then run `pytest`.
- Keep workflow logic deterministic; isolate Git, BitBake, AI tools, and other external integrations in adapters.
- Keep the changeset as small as possible and make sure to understand the codebase enough to identify opportunities for reuse and to maintain consistency.
- For each coherent change, create a separate commit, with an expressive title and a short summary of the purpose/goal of the change (the WHY).

## Design considerations

- Prefer dependency injection so production behavior can replace external and
  environment-dependent collaborators with deterministic test doubles.
- Inject collaborators through constructors to make behavior replaceable in tests.
- Add `Protocol`s only for externally supplied or intentionally extensible interfaces; mock internal collaborators instead.
- In tests, use `Mock(spec=...)` or autospecced mocks so interface changes fail loudly. Prefer pytest fixtures, `tmp_path`, and `monkeypatch` for filesystem and environment isolation.
- Unit and integration tests must mock or fake external tools, including Git,
  BitBake, shells, AI CLIs, and network-backed services; never invoke them
  through real subprocesses. Reuse test doubles across test levels from shared
  helpers instead of duplicating them.

## Coding conventions

- Start every Python file with a short module docstring. Give every public function and method a concise Google-style docstring.
- Keep language concise. Add comments only to explain non-obvious intent; do not restate code.
- Break up long methods into smaller, private ones with speaking names.
