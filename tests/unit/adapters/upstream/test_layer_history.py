"""Tests for upstream layer branch discovery."""

from pathlib import Path
from unittest.mock import Mock, call

import pytest

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import CommitInfo, GitClient
from bb_remediate.adapters.layer_setup import LayerSetup
from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
from bb_remediate.adapters.upstream.layer_history import (
    FixCandidateConfidence,
    FixCandidateKind,
    LayerHistory,
    TrackedTip,
)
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

    tracked = history.get_tracked_tip(workspace, "meta-example", "scarthgap")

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

    tracked = history.get_tracked_tip(workspace, "meta-example")

    assert tracked.branch == "styhead"
    git.list_remote_branches.assert_not_called()


def test_unique_remote_branch_is_inferred(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, _ = history_context
    git.list_remote_branches.return_value = ["main", "next", "archive"]
    git.head_commit_at_ref.side_effect = ["1" * 40, "2" * 40, "3" * 40, "2" * 40]
    git.is_merged.side_effect = [False, True, False, True]

    tracked = history.get_tracked_tip(workspace, "meta-example")

    assert tracked.branch == "next"
    assert tracked.tip == "2" * 40
    assert git.fetch_ref.call_args_list == [
        call(repo, "main"),
        call(repo, "next"),
        call(repo, "archive"),
        call(repo, "next"),
    ]


@pytest.mark.parametrize(
    "branches, merges", [(["main"], [False]), (["a", "b"], [True, True])]
)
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
        history.get_tracked_tip(workspace, "meta-example")


def test_selected_branch_must_contain_pinned_revision(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, _, git, _ = history_context
    git.head_commit_at_ref.return_value = "b" * 40
    git.is_merged.return_value = False

    with pytest.raises(RuntimeError, match="is not an ancestor"):
        history.get_tracked_tip(workspace, "meta-example", "main")


def test_rejects_setup_origin_mismatch(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, _, git, _ = history_context
    git.origin_matches.return_value = False

    with pytest.raises(RuntimeError, match="origin does not match"):
        history.get_tracked_tip(workspace, "meta-example", "main")


def test_recipe_helpers_resolve_directory_and_version_at_tip(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, _ = history_context
    source = repo / "meta-example" / "recipes" / "curl" / "curl_8.0.bb"
    source.parent.mkdir(parents=True)
    history.bitbake.get_recipe_source_and_version.return_value = (source, "8.0")
    git.list_files_at_ref.return_value = [Path("meta-example/recipes/curl/curl_8.1.bb")]

    recipe_dir = Path("meta-example/recipes/curl")
    assert history.get_recipe_dir(workspace, "meta-example", "curl") == recipe_dir
    assert (
        history.get_recipe_version_at(workspace, "meta-example", "curl", "b" * 40)
        == "8.1"
    )
    git.list_files_at_ref.assert_called_with(repo, "b" * 40, recipe_dir)


def test_recipe_version_follows_unique_moved_directory(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, _ = history_context
    source = repo / "meta-example" / "recipes-old" / "curl" / "curl_8.0.bb"
    source.parent.mkdir(parents=True)
    history.bitbake.get_recipe_source_and_version.return_value = (source, "8.0")
    git.list_files_at_ref.side_effect = [
        [],
        [
            Path("meta-example/recipes-network/curl/curl_8.1.bb"),
            Path("meta-example/recipes-network/other/other_1.0.bb"),
        ],
    ]

    assert (
        history.get_recipe_version_at(workspace, "meta-example", "curl", "b" * 40)
        == "8.1"
    )


def test_find_fix_candidates_returns_earliest_valid_version_bump(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    directory = Path("meta-example/recipes/curl")
    source = repo / directory / "curl_8.0.bb"
    source.parent.mkdir(parents=True)
    history.bitbake.get_recipe_source_and_version.return_value = (source, "8.0")
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "f" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    first = CommitInfo(
        "b" * 40,
        "curl: fix CVE-2025-1000",
        "",
        (directory / "curl_8.1.bb",),
    )
    later = CommitInfo(
        "c" * 40,
        "curl: upgrade 8.2",
        "",
        (directory / "curl_8.2.bb",),
    )
    git.search_history.side_effect = [
        [first],
        [first],
        [first],
        [],
        [first, later],
    ]
    git.list_changed_files.side_effect = [
        [directory / "curl_8.1.bb"],
        [directory / "curl_8.2.bb"],
    ]
    git.is_merged.return_value = True
    git.list_files_at_ref.return_value = [directory / "curl_8.2.bb"]

    candidates = history.find_fix_candidates(
        workspace,
        "meta-example",
        "curl",
        "CVE-2025-1000",
        "8.1",
        upstream_branch="scarthgap",
    )

    assert len(candidates) == 1
    assert candidates[0].commit == "b" * 40
    assert candidates[0].target_version == "8.1"
    assert candidates[0].kind is FixCandidateKind.VERSION_BUMP
    assert candidates[0].confidence is FixCandidateConfidence.HIGH
    assert candidates[0].signals == (
        "diff:CVE-2025-1000",
        "message:CVE-2025-1000",
        "version:8.1>=8.1",
    )
    history.get_tracked_tip.assert_called_once_with(
        workspace, "meta-example", "scarthgap"
    )


def test_find_fix_candidates_retains_patch_only_evidence(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    directory = Path("meta-example/recipes/curl")
    source = repo / directory / "curl_8.0.bb"
    source.parent.mkdir(parents=True)
    history.bitbake.get_recipe_source_and_version.return_value = (source, "8.0")
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "f" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    patch = CommitInfo(
        "b" * 40,
        "curl: backport CVE-2025-1000",
        "",
        (directory / "files" / "CVE-2025-1000.patch",),
    )
    git.search_history.side_effect = [
        [patch],
        [patch],
        [],
        [patch],
        [],
    ]
    git.list_files_at_ref.side_effect = [
        [directory / "curl_8.0.bb"],
        [directory / "curl_8.0.bb"],
    ]

    candidates = history.find_fix_candidates(
        workspace,
        "meta-example",
        "curl",
        "CVE-2025-1000",
        "8.1",
    )

    assert len(candidates) == 1
    assert candidates[0].kind is FixCandidateKind.PATCH_ADDED
    assert candidates[0].target_version == "8.0"
    assert candidates[0].paths == patch.paths
    assert candidates[0].confidence is FixCandidateConfidence.HIGH
    git.list_changed_files.assert_not_called()


def test_find_fix_candidates_rejects_nonlocal_version_bump(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    directory = Path("meta-example/recipes/curl")
    source = repo / directory / "curl_8.0.bb"
    source.parent.mkdir(parents=True)
    history.bitbake.get_recipe_source_and_version.return_value = (source, "8.0")
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "f" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    bump = CommitInfo(
        "b" * 40,
        "curl: upgrade",
        "",
        (directory / "curl_8.1.bb",),
    )
    git.search_history.side_effect = [[], [], [], [], [bump]]
    git.list_changed_files.return_value = [
        directory / "curl_8.1.bb",
        Path("conf/layer.conf"),
    ]
    git.is_merged.return_value = True
    git.list_files_at_ref.return_value = [directory / "curl_8.1.bb"]

    assert (
        history.find_fix_candidates(
            workspace,
            "meta-example",
            "curl",
            "CVE-2025-1000",
            "8.1",
        )
        == []
    )


def test_impact_reports_global_paths_and_compatibility_changes(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "b" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    commits = [
        CommitInfo("1" * 40, "one", "", ()),
        CommitInfo("2" * 40, "two", "", ()),
        CommitInfo("3" * 40, "three", "", ()),
    ]
    changed = [
        Path("meta-example/recipes/curl/curl_8.1.bb"),
        Path("meta-example/classes/network.bbclass"),
        Path("meta-example/conf/layer.conf"),
        Path("README"),
    ]
    git.search_history.return_value = commits
    git.list_changed_files.return_value = changed
    git.read_file_at_ref.side_effect = [
        'LAYERSERIES_COMPAT_meta-example = "mickledore"\n',
        (
            'LAYERSERIES_COMPAT_meta-example = "scarthgap"\n'
            'LAYERDEPENDS_meta-example = "core"\n'
        ),
    ]

    impact = history.get_impact(
        workspace,
        "meta-example",
        ["zlib", "curl", "openssl"],
        upstream_branch="scarthgap",
    )

    assert impact.commit_count == 3
    assert impact.changed_paths == tuple(sorted(changed, key=Path.as_posix))
    assert impact.deployed_recipe_count == 3
    assert impact.changed_deployed_recipes == ("curl",)
    assert impact.global_impact_paths == (
        Path("meta-example/classes/network.bbclass"),
        Path("meta-example/conf/layer.conf"),
    )
    assert impact.compatibility_changes == (
        ('meta-example/conf/layer.conf:LAYERDEPENDS_meta-example: <unset> -> "core"'),
        (
            "meta-example/conf/layer.conf:LAYERSERIES_COMPAT_meta-example: "
            '"mickledore" -> "scarthgap"'
        ),
    )
    assert impact.impact_rank == 10


def test_impact_rank_tracks_changed_deployed_recipe_share(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "b" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    git.search_history.return_value = []
    git.list_changed_files.return_value = [
        Path("meta-example/recipes/curl/curl.inc"),
        Path("meta-example/recipes/openssl/openssl_3.0.bb"),
    ]

    impact = history.get_impact(
        workspace,
        "meta-example",
        ["curl", "openssl", "zlib", "libssh"],
    )

    assert impact.changed_deployed_recipes == ("curl", "openssl")
    assert impact.global_impact_paths == ()
    assert impact.compatibility_changes == ()
    assert impact.impact_rank == 5


def test_impact_ignores_recipe_local_include_files_for_global_risk(
    history_context: tuple[LayerHistory, Workspace, Path, Mock, Mock],
) -> None:
    history, workspace, repo, git, setup = history_context
    tracked = TrackedTip(
        LayerRepository(repo / "meta-example", repo, setup),
        "main",
        "a" * 40,
        "b" * 40,
    )
    history.get_tracked_tip = Mock(return_value=tracked)
    git.search_history.return_value = []
    git.list_changed_files.return_value = [Path("meta-example/recipes/curl/common.inc")]

    impact = history.get_impact(workspace, "meta-example", [])

    assert impact.global_impact_paths == ()
    assert impact.impact_rank == 0
