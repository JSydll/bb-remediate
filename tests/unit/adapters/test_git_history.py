"""Tests for Git history search command construction."""

import subprocess
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from bb_remediate.adapters.git_client import (
    COMMIT_FIELD_SEPARATOR,
    COMMIT_LOG_FORMAT,
    COMMIT_RECORD_SEPARATOR,
    CommitInfo,
    GitClient,
)


def completed(stdout: str = "") -> subprocess.CompletedProcess[str]:
    """Return a successful subprocess result for a mocked Git call."""
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


def test_git_client_uses_injected_command_runner(tmp_path: Path) -> None:
    repo = tmp_path / "layer"
    runner = Mock(return_value=completed("main\n"))

    assert GitClient(command_runner=runner).current_branch(repo) == "main"
    runner.assert_called_once_with(
        ["git", "branch", "--show-current"],
        cwd=repo,
        env=None,
        capture_output=True,
        text=True,
        check=False,
    )


def test_search_history_builds_filters_and_parses_commits(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "layer"
    repo.mkdir()
    client = GitClient()
    client._run = Mock(
        side_effect=[
            completed(
                f"first{COMMIT_FIELD_SEPARATOR}First"
                f"{COMMIT_FIELD_SEPARATOR}Body"
                f"{COMMIT_RECORD_SEPARATOR}"
            ),
            completed("recipes/curl/curl_8.5.0.bb\n"),
        ]
    )

    commits = client.search_history(
        repo,
        "base",
        "HEAD",
        paths=(Path("recipes/curl"),),
        grep=("CVE-2024-1000",),
        pickaxe=("CVE-2024-1000",),
        name_status=True,
    )

    assert commits == [
        CommitInfo(
            oid="first",
            subject="First",
            body="Body",
            paths=(Path("recipes/curl/curl_8.5.0.bb"),),
        )
    ]
    client._run.assert_any_call(
        repo,
        "log",
        "--reverse",
        "--no-merges",
        "base..HEAD",
        "-i",
        "-E",
        "--grep=CVE-2024-1000",
        "-SCVE-2024-1000",
        "-M",
        "--diff-filter=AR",
        f"--format={COMMIT_LOG_FORMAT}",
        "--",
        "recipes/curl",
    )


@pytest.mark.parametrize(
    ("operation", "arguments"),
    [
        (("update_path", Path("recipe.bb"), "add"), ("add", "--", "recipe.bb")),
        (
            ("update_path", Path("recipe.bb"), "checkout-theirs"),
            ("checkout", "--theirs", "--", "recipe.bb"),
        ),
        (("cherry_pick_control", "continue"), ("cherry-pick", "--continue")),
    ],
)
def test_bounded_git_operations_delegate_to_command_runner(
    tmp_path: Path,
    operation: tuple[object, ...],
    arguments: tuple[str, ...],
) -> None:
    repo = tmp_path / "repo"
    client = GitClient()
    client._run = Mock(return_value=completed())
    name, *values = operation

    method = getattr(client, str(name))
    assert method(repo, *values)

    client._run.assert_called_once_with(repo, *arguments, env=None)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("message", ("commit", "-m", "message")),
        (None, ("commit", "--amend", "--no-edit")),
    ],
)
def test_commit_builds_staged_and_amend_commands(
    tmp_path: Path,
    message: str | None,
    expected: tuple[str, ...],
) -> None:
    repo = tmp_path / "repo"
    client = GitClient()
    client._run = Mock(
        side_effect=(
            [completed(), completed()]
            if message is None
            else [
                subprocess.CompletedProcess([], 1),
                completed(),
            ]
        )
    )

    assert client.commit(repo, message, amend=message is None)

    if message is None:
        client._run.assert_called_once_with(repo, *expected, env=None)
    else:
        assert client._run.call_args_list == [
            call(
                repo,
                "diff",
                "--cached",
                "--quiet",
                log_failure=False,
                env=None,
            ),
            call(repo, *expected, env=None),
        ]


@pytest.mark.parametrize(
    ("action", "arguments"),
    [
        ("status", ("status", "--porcelain=v1")),
        ("diff", ("diff", "--no-ext-diff", "--no-textconv")),
        ("log", ("log", "--no-ext-diff", "-n", "10", "--oneline")),
    ],
)
def test_bounded_git_reads_delegate_to_command_runner(
    tmp_path: Path,
    action: str,
    arguments: tuple[str, ...],
) -> None:
    repo = tmp_path / "repo"
    client = GitClient()
    client._run = Mock(return_value=completed("output"))

    assert client.read_output(repo, action) == "output"

    client._run.assert_called_once_with(repo, *arguments)


def test_list_changed_files_supports_staged_index(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    client = GitClient()
    client._run = Mock(return_value=completed("allowed.c\0denied.c\0"))

    assert client.list_changed_files(repo, staged=True) == [
        Path("allowed.c"),
        Path("denied.c"),
    ]

    client._run.assert_called_once_with(
        repo,
        "diff",
        "--cached",
        "--name-only",
        "-z",
        "--",
        log_failure=True,
    )
