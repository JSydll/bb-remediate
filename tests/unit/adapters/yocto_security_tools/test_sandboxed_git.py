"""Tests for Copilot's host-validated cve-agent Git tool."""

import json
import os
from pathlib import Path
from unittest.mock import Mock, call, create_autospec

import pytest

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.yocto_security_tools import sandboxed_git


@pytest.fixture
def git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Provide an injected Git client for an authorized worktree."""
    root = tmp_path / "repo"
    root.mkdir()
    client = create_autospec(GitClient, instance=True)
    client.repository_root.return_value = root
    client.update_path.return_value = True
    client.read_output.return_value = ""
    client.head_commit.return_value = "head"
    client.commit.return_value = True
    client.list_changed_files.return_value = []
    client.git_path.return_value = None
    client.cherry_pick_control.return_value = True
    monkeypatch.setenv("BB_REMEDIATE_COPILOT_ALLOWED_FILES", json.dumps(["allowed.c"]))
    monkeypatch.chdir(root)
    return client


def test_tool_stages_and_commits_only_authorized_paths(git: Mock) -> None:
    root = Path.cwd()
    assert sandboxed_git._run(["add", "allowed.c"], git) == 0
    git.update_path.assert_called_once_with(root, Path("allowed.c"), "add")

    git.list_changed_files.return_value = [Path("allowed.c")]
    assert sandboxed_git._run(["commit", "-m", "authorized"], git) == 0
    git.commit.assert_called_once_with(root, "authorized")


def test_tool_rejects_unauthorized_paths_and_staged_files(git: Mock) -> None:
    with pytest.raises(ValueError, match="outside the cve-agent scope"):
        sandboxed_git._run(["add", "denied.c"], git)

    git.list_changed_files.return_value = [Path("denied.c")]
    with pytest.raises(ValueError, match="staged paths"):
        sandboxed_git._run(["commit", "-m", "unauthorized"], git)


def test_tool_rejects_unbounded_and_traversal_actions(
    tmp_path: Path, git: Mock
) -> None:
    with pytest.raises(ValueError, match="unsupported action"):
        sandboxed_git._run(["cherry-pick", "HEAD"], git)
    outside = tmp_path / "outside.c"
    with pytest.raises(ValueError, match="outside the Git worktree"):
        sandboxed_git._run(["add", os.fspath(outside)], git)


def test_tool_allows_only_bounded_git_read_actions(
    git: Mock, capsys: pytest.CaptureFixture[str]
) -> None:
    root = Path.cwd()
    git.read_output.side_effect = [
        "M allowed.c\n",
        "diff output\n",
        "head subject\n",
    ]

    assert sandboxed_git._run(["status"], git) == 0
    assert sandboxed_git._run(["diff"], git) == 0
    assert sandboxed_git._run(["head"], git) == 0
    assert sandboxed_git._run(["log"], git) == 0

    assert git.read_output.call_args_list == [
        call(root, "status"),
        call(root, "diff"),
        call(root, "log"),
    ]
    git.head_commit.assert_called_once_with(root)
    assert capsys.readouterr().out == ("M allowed.c\ndiff output\nhead\nhead subject\n")

    with pytest.raises(ValueError, match="does not accept arguments"):
        sandboxed_git._run(["diff", "--output=/tmp/escape"], git)
    with pytest.raises(ValueError, match="does not accept arguments"):
        sandboxed_git._run(["status", "--ignored"], git)


def test_tool_completes_and_amends_an_authorized_cherry_pick(git: Mock) -> None:
    root = Path.cwd()
    git.list_changed_files.return_value = [Path("allowed.c")]

    assert sandboxed_git._run(["cherry-pick-continue"], git) == 0
    assert sandboxed_git._run(["amend", "-m", "resolved and amended"], git) == 0
    assert sandboxed_git._run(["amend", "--no-edit"], git) == 0

    git.cherry_pick_control.assert_called_once_with(root, "continue")
    git.commit.assert_any_call(root, "resolved and amended", amend=True)
    git.commit.assert_called_with(root, None, amend=True)


def test_tool_rejects_unscoped_amend_and_sequencer_arguments(
    git: Mock,
) -> None:
    git.list_changed_files.side_effect = [
        [Path("allowed.c")],
        [Path("denied.c")],
    ]
    with pytest.raises(ValueError, match="current commit has paths"):
        sandboxed_git._run(["amend", "-m", "denied"], git)
    with pytest.raises(ValueError, match="does not accept arguments"):
        sandboxed_git._run(["cherry-pick-abort", "--all"], git)


def test_tool_refuses_skip_in_a_multi_commit_sequence(git: Mock) -> None:
    cherry_pick_head = Path.cwd() / ".git" / "CHERRY_PICK_HEAD"
    cherry_pick_head.parent.mkdir()
    cherry_pick_head.touch()
    todo = Path.cwd() / ".git" / "sequencer" / "todo"
    todo.parent.mkdir()
    todo.write_text("pick first\npick second\n", encoding="utf-8")
    git.git_path.side_effect = [cherry_pick_head, todo]

    with pytest.raises(ValueError, match="multi-commit"):
        sandboxed_git._run(["cherry-pick-skip"], git)


def test_tool_refuses_sequencer_action_without_active_cherry_pick(git: Mock) -> None:
    with pytest.raises(ValueError, match="no cherry-pick"):
        sandboxed_git._run(["cherry-pick-abort"], git)


def test_tool_returns_failure_from_git_client(git: Mock) -> None:
    git.update_path.return_value = False
    assert sandboxed_git._run(["add", "allowed.c"], git) == 1
