"""Tests for synchronizing layer checkouts with the layer setup manager."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.workspace import Workspace


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


def test_collecting_multiple_layer_commits_and_synchronizing(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, first, second, resolver = sync_case
    root = workspace.root
    source = root.parent / "source"
    git(root, "branch", "staging")
    git(root, "switch", "-qc", "feature")
    git(layer, "checkout", "-q", "--detach", second)
    git(root, "add", "layers/meta")
    git(root, "commit", "-qm", "first pin")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    third = git(source, "rev-parse", "HEAD")
    git(layer, "fetch", "-q", "origin")
    git(layer, "checkout", "-q", "--detach", third)
    git(root, "add", "layers/meta")
    git(root, "commit", "-qm", "second pin")
    git(root, "switch", "-q", "staging")
    resolver.synchronize(workspace, "meta-example")
    assert git(layer, "rev-parse", "HEAD") == first
    assert GitClient().merge_branch(root, "feature")
    resolver.synchronize(workspace, "meta-example")
    assert git(layer, "rev-parse", "HEAD") == third
    assert git(root, "status", "--porcelain") == ""


def test_sync_refuses_staged_gitlink_changes(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    git(layer, "checkout", "-q", "--detach", target)
    git(workspace.root, "add", "layers/meta")
    with pytest.raises(RuntimeError, match="unrelated changes"):
        resolver.synchronize_all(workspace)
    assert git(layer, "rev-parse", "HEAD") == target
    assert git(workspace.root, "diff", "--cached", "--name-only") == "layers/meta"


def test_sync_refuses_dirty_layer_before_moving_checkout(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    git(layer, "checkout", "-q", "--detach", target)
    (layer / "curl.bb").write_text("local edits", encoding="utf-8")
    with pytest.raises(RuntimeError, match="uncommitted changes"):
        resolver.synchronize_all(workspace)
    assert git(layer, "rev-parse", "HEAD") == target
    assert (layer / "curl.bb").read_text(encoding="utf-8") == "local edits"


def test_sync_preflights_every_layer_before_moving_any_checkout(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    root = workspace.root
    source = root.parent / "source"
    git(
        root,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(source),
        "layers/second",
    )
    second_layer = root / "layers/second"
    git(root, "add", ".gitmodules", "layers/second")
    git(root, "commit", "-qm", "add second layer")
    git(layer, "checkout", "-q", "--detach", target)
    (second_layer / "curl.bb").write_text("local edits", encoding="utf-8")
    resolver.bitbake_layers.show_layers.return_value = [
        LayerInfo("meta-example", layer, 5),
        LayerInfo("second", second_layer, 5),
    ]

    with pytest.raises(RuntimeError, match="uncommitted changes"):
        resolver.synchronize_all(workspace)

    assert git(layer, "rev-parse", "HEAD") == target
    assert (second_layer / "curl.bb").read_text(encoding="utf-8") == "local edits"


def test_sync_reports_checkout_failure(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, layer, _, target, resolver = sync_case
    git(layer, "checkout", "-q", "--detach", target)
    monkeypatch.setattr(resolver.git, "checkout_detached", Mock(return_value=False))

    with pytest.raises(RuntimeError, match="Unable to check out layer revision"):
        resolver.synchronize_all(workspace)


def test_sync_fetches_missing_pinned_revision_from_annotated_tag(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, _, resolver = sync_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("tagged", encoding="utf-8")
    git(source, "commit", "-qam", "tagged")
    target = git(source, "rev-parse", "HEAD")
    git(source, "tag", "-a", "reviewed", "-m", "Reviewed")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    git(workspace.root, "update-index", "--cacheinfo", f"160000,{target},layers/meta")
    git(workspace.root, "commit", "-qm", "pin tagged revision")
    refs_before = git(layer, "for-each-ref", "--format=%(refname) %(objectname)")

    resolver.synchronize_all(workspace)

    assert git(layer, "rev-parse", "HEAD") == target
    assert git(workspace.root, "status", "--porcelain") == ""
    assert (
        git(layer, "for-each-ref", "--format=%(refname) %(objectname)") == refs_before
    )


def test_sync_rejects_mismatched_origin_when_pinned_revision_is_missing(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, _, resolver = sync_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    target = git(source, "rev-parse", "HEAD")
    git(workspace.root, "update-index", "--cacheinfo", f"160000,{target},layers/meta")
    git(workspace.root, "commit", "-qm", "pin newer revision")
    git(layer, "remote", "set-url", "origin", str(workspace.root / "other"))

    with pytest.raises(RuntimeError, match="origin does not match"):
        resolver.synchronize_all(workspace)

    assert git(layer, "rev-parse", "HEAD") != target
