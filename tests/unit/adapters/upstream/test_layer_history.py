"""Tests for upstream layer branch discovery."""

from pathlib import Path
from unittest.mock import Mock, call

import pytest

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import LayerSetup
from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
from bb_remediate.adapters.upstream.layer_history import LayerHistory
from bb_remediate.workspace import Workspace


@pytest.fixture
def history_context(
    tmp_path: Path,
) -> tuple[LayerHistory, Workspace, Path, Mock, Mock]:
    root = tmp_path / "product"
    repo = root / "sources" / "meta-collection"
    layer_path = repo / "meta-example"
    layer_path.mkdir(parents=True)
    workspace = Workspace(root=root, build_dir=root, state_dir=root / "state", env={})
    git = Mock(spec=GitClient)
    git.fetch_ref.return_value = True
    git.origin_matches.return_value = True
    setup = Mock(spec=LayerSetup)
    setup.validate_base.return_value = "a" * 40
    setup.get_remote_url.return_value = "https://example.com/layer.git"
    setup.get_tracked_branch.return_value = None
    repository = LayerRepository(layer_path, repo, setup)
    resolver = Mock(spec=LayerSetupManager)
    resolver.resolve.return_value = repository
    history = LayerHistory(git, resolver, Mock(spec=Bitbake))
    return history, workspace, repo, git, setup


def test_configured_branch_takes_precedence_and_requires_ancestry(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    git.head_commit_at_ref.return_value = "b" * 40
    git.is_merged.return_value = True

    tracked = history.tracked_tip(workspace, "meta-example", "scarthgap")

    assert tracked.branch == "scarthgap"
    assert tracked.base == "a" * 40
    assert tracked.tip == "b" * 40
    setup.get_tracked_branch.assert_not_called()
    git.list_remote_branches.assert_not_called()
    git.fetch_ref.assert_called_once_with(repo, "scarthgap")
    git.is_merged.assert_called_once_with(repo, "a" * 40, "b" * 40)


def test_setup_branch_is_used_when_configuration_is_absent(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, _, git, setup = history_context
    setup.get_tracked_branch.return_value = "styhead"
    git.head_commit_at_ref.return_value = "b" * 40
    git.is_merged.return_value = True

    tracked = history.tracked_tip(workspace, "meta-example")

    assert tracked.branch == "styhead"
    git.list_remote_branches.assert_not_called()


def test_unique_remote_branch_is_inferred(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, _ = history_context
    git.list_remote_branches.return_value = ["main", "next", "archive"]
    git.head_commit_at_ref.side_effect = ["1" * 40, "2" * 40, "3" * 40, "2" * 40]
    git.is_merged.side_effect = [False, True, False, True]

    tracked = history.tracked_tip(workspace, "meta-example")

    assert tracked.branch == "next"
    assert tracked.tip == "2" * 40
    assert git.fetch_ref.call_args_list == [
        call(repo, "main"),
        call(repo, "next"),
        call(repo, "archive"),
        call(repo, "next"),
    ]


@pytest.mark.parametrize("branches, merges", [(["main"], [False]), (["a", "b"], [True, True])])
def test_unresolved_heuristic_requires_manual_branch_selection(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
    branches: list[str],
    merges: list[bool],
) -> None:
    history, workspace, _, git, _ = history_context
    git.list_remote_branches.return_value = branches
    git.head_commit_at_ref.side_effect = [
        f"{index + 1}" * 40 for index in range(len(branches))
    ]
    git.is_merged.side_effect = merges

    with pytest.raises(RuntimeError, match="upstream branch selection"):
        history.tracked_tip(workspace, "meta-example")


def test_selected_branch_must_contain_pinned_revision(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, _, git, _ = history_context
    git.head_commit_at_ref.return_value = "b" * 40
    git.is_merged.return_value = False

    with pytest.raises(RuntimeError, match="is not an ancestor"):
        history.tracked_tip(workspace, "meta-example", "main")


def test_rejects_setup_origin_mismatch(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, _, git, _ = history_context
    git.origin_matches.return_value = False

    with pytest.raises(RuntimeError, match="origin does not match"):
        history.tracked_tip(workspace, "meta-example", "main")
