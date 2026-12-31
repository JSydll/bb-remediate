"""Constrain Git mutations to cve-agent's authorized files."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.yocto_security_tools import SANDBOXED_GIT_TOOL

_MUTATING_PATH_ACTIONS = {"add", "rm", "checkout-ours", "checkout-theirs"}
_READ_ACTIONS = {"status", "diff", "head", "log"}
_SEQUENCER_ACTIONS = {
    "cherry-pick-continue",
    "cherry-pick-abort",
    "cherry-pick-skip",
}


def main() -> int:
    """Run one allow-listed Git mutation in the cve-agent workspace.

    Returns:
        The delegated Git operation's exit status.
    """
    try:
        return _run(sys.argv[1:])
    except (RuntimeError, ValueError) as error:
        print(f"{SANDBOXED_GIT_TOOL}: {error}", file=sys.stderr)
        return 2


def _run(arguments: list[str], git: GitClient | None = None) -> int:
    if not arguments:
        raise ValueError("a Git action is required")
    client = git if git is not None else GitClient(environment=_git_environment())
    root = client.repository_root(Path.cwd())
    action, *values = arguments
    allowed = _allowed_paths(root)
    if action in _MUTATING_PATH_ACTIONS:
        return int(not _path_action(client, action, values, root, allowed))
    if action in _READ_ACTIONS:
        return _read_action(client, action, values, root)
    if action in {"amend", "commit"}:
        return _commit_action(
            client,
            values,
            root,
            allowed,
            amend=action == "amend",
        )
    if action in _SEQUENCER_ACTIONS:
        return _sequencer_action(client, action, values, root, allowed)
    raise ValueError(f"unsupported action {action!r}")


def _allowed_paths(root: Path) -> set[str]:
    raw = os.environ.get("BB_REMEDIATE_COPILOT_ALLOWED_FILES")
    if not raw:
        raise ValueError("allowed-file scope is unavailable")
    try:
        values = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError("allowed-file scope is invalid") from error
    if not isinstance(values, list) or not values:
        raise ValueError("allowed-file scope is empty")
    allowed: set[str] = set()
    for value in values:
        if not isinstance(value, str) or not value:
            raise ValueError("allowed-file scope is invalid")
        allowed.add(_relative_path(value, root))
    return allowed


def _path_action(
    git: GitClient,
    action: str,
    values: list[str],
    root: Path,
    allowed: set[str],
) -> bool:
    if len(values) != 1:
        raise ValueError(f"action {action!r} requires exactly one path")
    path = _relative_path(values[0], root)
    if path not in allowed:
        raise ValueError(f"path is outside the cve-agent scope: {path}")
    operation = "remove" if action == "rm" else action
    return git.update_path(root, Path(path), operation)


def _read_action(git: GitClient, action: str, values: list[str], root: Path) -> int:
    if values:
        raise ValueError(f"read action {action!r} does not accept arguments")
    if action == "head":
        print(git.head_commit(root))
    else:
        print(git.read_output(root, action), end="")
    return 0


def _validate_staged_paths(
    git: GitClient,
    root: Path,
    allowed: set[str],
    *,
    require_staged: bool = False,
) -> set[str]:
    staged = {
        _relative_path(path.as_posix(), root)
        for path in git.list_changed_files(root, staged=True)
    }
    unauthorized = staged - allowed
    if unauthorized:
        raise ValueError(
            "staged paths are outside the cve-agent scope: "
            + ", ".join(sorted(unauthorized))
        )
    if require_staged and not staged:
        raise ValueError("no scoped files are staged")
    return staged


def _commit_action(
    git: GitClient,
    values: list[str],
    root: Path,
    allowed: set[str],
    *,
    amend: bool = False,
) -> int:
    preserve_message = amend and values == ["--no-edit"]
    if not preserve_message and (
        len(values) != 2 or values[0] not in {"-m", "--message"}
    ):
        raise ValueError("commit requires -m MESSAGE or amend --no-edit")
    _validate_staged_paths(git, root, allowed, require_staged=not amend)
    if not amend:
        return int(not git.commit(root, values[1]))

    current = {
        _relative_path(path.as_posix(), root)
        for path in git.list_changed_files(root, "HEAD")
    }
    unauthorized_current = current - allowed
    if unauthorized_current:
        raise ValueError(
            "current commit has paths outside the cve-agent scope: "
            + ", ".join(sorted(unauthorized_current))
        )
    message = None if preserve_message else values[1]
    return int(not git.commit(root, message, amend=True))


def _sequencer_action(
    git: GitClient,
    action: str,
    values: list[str],
    root: Path,
    allowed: set[str],
) -> int:
    if values:
        raise ValueError(f"sequencer action {action!r} does not accept arguments")
    if action == "cherry-pick-continue":
        _validate_staged_paths(git, root, allowed, require_staged=True)
        return int(not git.cherry_pick_control(root, "continue"))
    cherry_pick_head = git.git_path(root, "CHERRY_PICK_HEAD")
    if cherry_pick_head is None or not cherry_pick_head.is_file():
        raise ValueError("no cherry-pick sequencer is active")
    if action == "cherry-pick-abort":
        return int(not git.cherry_pick_control(root, "abort"))
    todo_path = git.git_path(root, "sequencer/todo")
    remaining = (
        sum(
            1
            for line in todo_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
        if todo_path is not None and todo_path.is_file()
        else 0
    )
    if remaining:
        raise ValueError(
            "skip is disabled while a multi-commit cherry-pick has remaining commits"
        )
    return int(not git.cherry_pick_control(root, "skip"))


def _relative_path(value: str, root: Path) -> str:
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        return resolved.relative_to(root).as_posix()
    except ValueError as error:
        raise ValueError(f"path is outside the Git worktree: {value}") from error


def _git_environment() -> dict[str, str]:
    env = dict(os.environ)
    for name in tuple(env):
        if name == "GIT_CONFIG_COUNT" or name.startswith(
            ("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")
        ):
            env.pop(name, None)
    return env
