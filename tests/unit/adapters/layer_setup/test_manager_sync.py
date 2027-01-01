"""Tests for synchronizing layer checkouts with the layer setup manager."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import LayerInfo
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.workspace import Workspace
from tests.helpers import fake_git


def test_collecting_multiple_layer_commits_and_synchronizing(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, first, second, resolver = sync_case
    root = workspace.root
    source = root.parent / "source"
    fake_git.prepare(root, "branch", "staging")
    fake_git.prepare(root, "switch", "-qc", "feature")
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    fake_git.prepare(root, "add", "layers/meta")
    fake_git.prepare(root, "commit", "-qm", "first pin")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "newer")
    third = fake_git.prepare(source, "rev-parse", "HEAD")
    fake_git.prepare(layer, "fetch", "-q", "origin")
    fake_git.prepare(layer, "checkout", "-q", "--detach", third)
    fake_git.prepare(root, "add", "layers/meta")
    fake_git.prepare(root, "commit", "-qm", "second pin")
    fake_git.prepare(root, "switch", "-q", "staging")
    resolver.synchronize(workspace, "meta-example")
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == first
    assert fake_git.client().merge_branch(root, "feature")
    resolver.synchronize(workspace, "meta-example")
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == third
    assert fake_git.prepare(root, "status", "--porcelain") == ""


def test_sync_refuses_staged_gitlink_changes(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    fake_git.prepare(layer, "checkout", "-q", "--detach", target)
    fake_git.prepare(workspace.root, "add", "layers/meta")
    with pytest.raises(RuntimeError, match="unrelated changes"):
        resolver.synchronize_all(workspace)
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == target
    assert (
        fake_git.prepare(workspace.root, "diff", "--cached", "--name-only")
        == "layers/meta"
    )


def test_sync_refuses_dirty_layer_before_moving_checkout(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    fake_git.prepare(layer, "checkout", "-q", "--detach", target)
    (layer / "curl.bb").write_text("local edits", encoding="utf-8")
    with pytest.raises(RuntimeError, match="uncommitted changes"):
        resolver.synchronize_all(workspace)
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == target
    assert (layer / "curl.bb").read_text(encoding="utf-8") == "local edits"


def test_sync_preflights_every_layer_before_moving_any_checkout(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, target, resolver = sync_case
    root = workspace.root
    source = root.parent / "source"
    fake_git.prepare(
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
    fake_git.prepare(root, "add", ".gitmodules", "layers/second")
    fake_git.prepare(root, "commit", "-qm", "add second layer")
    fake_git.prepare(layer, "checkout", "-q", "--detach", target)
    (second_layer / "curl.bb").write_text("local edits", encoding="utf-8")
    resolver.bitbake_layers.show_layers.return_value = [
        LayerInfo("meta-example", layer, 5),
        LayerInfo("second", second_layer, 5),
    ]

    with pytest.raises(RuntimeError, match="uncommitted changes"):
        resolver.synchronize_all(workspace)

    assert fake_git.prepare(layer, "rev-parse", "HEAD") == target
    assert (second_layer / "curl.bb").read_text(encoding="utf-8") == "local edits"


def test_sync_reports_checkout_failure(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, layer, _, target, resolver = sync_case
    fake_git.prepare(layer, "checkout", "-q", "--detach", target)
    monkeypatch.setattr(resolver.git, "checkout_detached", Mock(return_value=False))

    with pytest.raises(RuntimeError, match="Unable to check out layer revision"):
        resolver.synchronize_all(workspace)


def test_sync_fetches_missing_pinned_revision_from_annotated_tag(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, _, resolver = sync_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("tagged", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "tagged")
    target = fake_git.prepare(source, "rev-parse", "HEAD")
    fake_git.prepare(source, "tag", "-a", "reviewed", "-m", "Reviewed")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "newer")
    fake_git.prepare(
        workspace.root, "update-index", "--cacheinfo", f"160000,{target},layers/meta"
    )
    fake_git.prepare(workspace.root, "commit", "-qm", "pin tagged revision")
    refs_before = fake_git.prepare(
        layer, "for-each-ref", "--format=%(refname) %(objectname)"
    )

    resolver.synchronize_all(workspace)

    assert fake_git.prepare(layer, "rev-parse", "HEAD") == target
    assert fake_git.prepare(workspace.root, "status", "--porcelain") == ""
    assert (
        fake_git.prepare(layer, "for-each-ref", "--format=%(refname) %(objectname)")
        == refs_before
    )


def test_sync_rejects_mismatched_origin_when_pinned_revision_is_missing(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, _, _, resolver = sync_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "newer")
    target = fake_git.prepare(source, "rev-parse", "HEAD")
    fake_git.prepare(
        workspace.root, "update-index", "--cacheinfo", f"160000,{target},layers/meta"
    )
    fake_git.prepare(workspace.root, "commit", "-qm", "pin newer revision")
    fake_git.prepare(
        layer, "remote", "set-url", "origin", str(workspace.root / "other")
    )

    with pytest.raises(RuntimeError, match="origin does not match"):
        resolver.synchronize_all(workspace)

    assert fake_git.prepare(layer, "rev-parse", "HEAD") != target
