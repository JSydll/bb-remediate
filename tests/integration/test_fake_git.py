"""Checks that ``FakeGit`` behaves like Git where the scenarios rely on it."""

from pathlib import Path

import pytest
from fake_git import FakeGit


@pytest.fixture
def git() -> FakeGit:
    return FakeGit()


@pytest.fixture
def clone(tmp_path: Path) -> Path:
    path = tmp_path / "clone"
    path.mkdir()
    return path


def _commit_on_branch(git: FakeGit, clone: Path, branch: str, name: str) -> None:
    assert git.create_branch(clone, branch, "main")
    (clone / name).write_text(name, encoding="utf-8")
    assert git.commit_all(clone, f"add {name}")


def test_written_files_dirty_the_workspace_until_committed(
    git: FakeGit, clone: Path
) -> None:
    (clone / "a.txt").write_text("a", encoding="utf-8")
    assert not git.is_clean(clone)
    assert not git.create_branch(clone, "feature", "main")

    assert git.commit_all(clone, "add a")

    assert git.is_clean(clone)
    assert git.read_file_at_ref(clone, git.head_commit(clone), Path("a.txt")) == "a"


def test_checkout_materialises_the_branch_tree(git: FakeGit, clone: Path) -> None:
    _commit_on_branch(git, clone, "feature", "a.txt")

    assert git.checkout_branch(clone, "main")

    assert not (clone / "a.txt").exists()


def test_push_requires_lease_for_rewritten_history(git: FakeGit, clone: Path) -> None:
    _commit_on_branch(git, clone, "feature", "a.txt")
    assert git.push_branch(clone, "feature")
    old_head = git.remote_head("feature")
    git.advance_remote("main", {"m.txt": "m"})
    assert git.fetch_ref(clone, "main")
    assert git.rebase_branch(clone, "origin/main")

    assert not git.push_branch(clone, "feature")
    assert not git.push_branch(clone, "feature", expected_remote_head="other")
    assert git.push_branch(clone, "feature", expected_remote_head=old_head)
    assert git.remote_tree("feature") == {"a.txt": "a.txt", "m.txt": "m"}


def test_conflicting_rebase_leaves_the_branch_untouched(
    git: FakeGit, clone: Path
) -> None:
    _commit_on_branch(git, clone, "feature", "a.txt")
    head = git.head_commit(clone)
    git.advance_remote("main", {"a.txt": "other"})
    assert git.fetch_ref(clone, "main")

    assert not git.rebase_branch(clone, "origin/main")

    assert git.head_commit(clone) == head


def test_merge_and_ancestry(git: FakeGit, clone: Path) -> None:
    _commit_on_branch(git, clone, "feature", "a.txt")
    assert git.push_branch(clone, "feature")
    assert not git.is_merged(clone, "feature", "main")

    git.merge_remote("feature")
    assert git.fetch_ref(clone, "main")

    assert git.is_merged(clone, "feature", "origin/main")
    assert git.list_changed_files(clone, "main", "origin/main") == [Path("a.txt")]


def test_injected_failures_are_consumed(git: FakeGit, clone: Path) -> None:
    git.fail("fetch_ref", "main")

    assert not git.fetch_ref(clone, "main")
    assert git.fetch_ref(clone, "main")
