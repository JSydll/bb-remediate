"""Tests for Git history search command construction."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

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
