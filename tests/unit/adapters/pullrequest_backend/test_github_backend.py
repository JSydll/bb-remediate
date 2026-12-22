import json
import subprocess
from pathlib import Path

import pytest

from bb_remediate.adapters.pullrequest_backend import (
    PullRequestBackendType,
    create_pullrequest_backend,
)
from bb_remediate.adapters.pullrequest_backend.github import GitHubBackend
from bb_remediate.workflow_config import WorkflowConfig


def _result(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(
        args=["gh"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_factory_creates_github_backend() -> None:
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[Path(".")],
        product_layer=Path("layer"),
        sbom_path=Path("sbom"),
        product_context=Path("context"),
        product_name="test-product",
        product_variant="test-variant",
    )

    assert config.pullrequest_backend is PullRequestBackendType.GITHUB
    assert isinstance(create_pullrequest_backend(config), GitHubBackend)


def test_create_returns_existing_matching_pull_request(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = "https://github.com/example/project/pull/42"
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return _result(json.dumps([{"url": url}]))

    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run", run
    )

    result = GitHubBackend().create_pull_request(
        tmp_path, "feature/fix", "main", "Fix issue", "Details"
    )

    assert result == url
    assert len(calls) == 1
    assert calls[0][1:8] == [
        "pr",
        "list",
        "--head",
        "feature/fix",
        "--base",
        "main",
        "--state",
    ]


def test_create_opens_pull_request_with_explicit_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((args, kwargs))
        if "list" in args:
            return _result("[]")
        return _result("https://github.com/example/project/pull/7\n")

    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run", run
    )

    result = GitHubBackend().create_pull_request(
        tmp_path, "feature/fix", "main", "Fix issue", "Details"
    )

    assert result == "https://github.com/example/project/pull/7"
    assert calls[1][0] == [
        "gh",
        "pr",
        "create",
        "--head",
        "feature/fix",
        "--base",
        "main",
        "--title",
        "Fix issue",
        "--body",
        "Details",
    ]
    assert calls[1][1]["cwd"] == tmp_path


def test_create_draft_and_read_merged_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        if "list" in args:
            return _result("[]")
        if "create" in args:
            return _result("https://example/pr/1\n")
        return _result(
            json.dumps(
                {
                    "state": "MERGED",
                    "headRefName": "fix",
                    "baseRefName": "stable",
                    "isDraft": False,
                    "mergeCommit": {"oid": "a" * 40},
                    "headRefOid": "b" * 40,
                }
            )
        )

    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run", run
    )
    backend = GitHubBackend()
    assert (
        backend.create_pull_request(
            tmp_path, "fix", "stable", "Fix", "Details", draft=True
        )
        == "https://example/pr/1"
    )
    assert "--draft" in calls[1]
    review = backend.get_pull_request(tmp_path, "https://example/pr/1")
    assert (review.state, review.source_branch, review.target_branch) == (
        "MERGED",
        "fix",
        "stable",
    )
    assert review.merged_revision == "a" * 40


def test_existing_non_draft_request_is_not_accepted_as_draft(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if "list" in args:
            return _result(json.dumps([{"url": "https://example/pr/1"}]))
        return _result(
            json.dumps(
                {
                    "state": "OPEN",
                    "headRefName": "fix",
                    "baseRefName": "stable",
                    "isDraft": False,
                    "mergeCommit": None,
                    "headRefOid": "b" * 40,
                }
            )
        )

    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run", run
    )
    with pytest.raises(RuntimeError, match="not a draft"):
        GitHubBackend().create_pull_request(
            tmp_path, "fix", "stable", "Fix", "Details", draft=True
        )


def test_list_open_filters_source_branch_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pull_requests = [
        {"headRefName": "bb-remediate/patch/one", "url": "https://example/1"},
        {"headRefName": "other/branch", "url": "https://example/2"},
    ]
    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run",
        lambda *_args, **_kwargs: _result(json.dumps(pull_requests)),
    )

    assert GitHubBackend().list_open(tmp_path, "bb-remediate/patch/") == {
        "https://example/1": "bb-remediate/patch/one"
    }


def test_list_all_orders_review_history_newest_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entries = [
        {"headRefName": "review/a", "url": "old", "state": "CLOSED", "number": 1},
        {"headRefName": "review/a", "url": "new", "state": "OPEN", "number": 2},
        {"headRefName": "other", "url": "other", "state": "OPEN", "number": 3},
    ]
    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run",
        lambda *_args, **_kwargs: _result(json.dumps(entries)),
    )
    assert list(GitHubBackend().list_all(tmp_path, "review/").items()) == [
        ("new", ("review/a", "OPEN")),
        ("old", ("review/a", "CLOSED")),
    ]


@pytest.mark.parametrize(
    ("state", "expected"),
    [("MERGED", True), ("CLOSED", False), ("OPEN", False)],
)
def test_is_merged_reads_pull_request_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    state: str,
    expected: bool,
) -> None:
    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run",
        lambda *_args, **_kwargs: _result(json.dumps({"state": state})),
    )

    assert GitHubBackend().is_merged(tmp_path, "https://example/pr/1") is expected


def test_gh_failure_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run",
        lambda *_args, **_kwargs: _result(
            stderr="authentication required", returncode=1
        ),
    )

    with pytest.raises(RuntimeError, match="authentication required"):
        GitHubBackend().list_open(tmp_path, "bb-remediate/")


def test_gh_timeout_is_reported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(["gh", "pr", "list"], 1)

    monkeypatch.setattr(
        "bb_remediate.adapters.pullrequest_backend.github.subprocess.run", timeout
    )

    with pytest.raises(RuntimeError, match="timed out"):
        GitHubBackend(timeout_seconds=1).list_open(tmp_path, "bb-remediate/")
