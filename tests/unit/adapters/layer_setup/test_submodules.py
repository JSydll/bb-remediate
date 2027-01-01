"""Tests for product layer setup adapters."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
from bb_remediate.adapters.layer_setup.submodules import SubmoduleConfig
from bb_remediate.patching.downstream_layer import DownstreamLayerManager
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.workspace import Workspace
from tests.helpers import fake_git


@pytest.fixture
def submodule(tmp_path: Path) -> tuple[Path, Path, str, str]:
    source = tmp_path / "source"
    source.mkdir()
    fake_git.prepare(source, "init", "-q")
    fake_git.prepare(source, "config", "user.email", "test@example.com")
    fake_git.prepare(source, "config", "user.name", "Test")
    (source / "recipe").write_text("first", encoding="utf-8")
    fake_git.prepare(source, "add", "recipe")
    fake_git.prepare(source, "commit", "-qm", "first")
    first = fake_git.prepare(source, "rev-parse", "HEAD")
    (source / "recipe").write_text("second", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "second")
    second = fake_git.prepare(source, "rev-parse", "HEAD")

    product = tmp_path / "product"
    product.mkdir()
    fake_git.prepare(product, "init", "-q")
    fake_git.prepare(product, "config", "user.email", "test@example.com")
    fake_git.prepare(product, "config", "user.name", "Test")
    fake_git.prepare(
        product,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(source),
        "layers/meta",
    )
    repo = product / "layers/meta"
    fake_git.prepare(repo, "checkout", "-q", "--detach", first)
    fake_git.prepare(product, "add", ".gitmodules", "layers/meta")
    fake_git.prepare(product, "commit", "-qm", "add layer")
    return product, repo, first, second


def test_submodule_pin_stages_gitlink_and_commits(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    client = fake_git.client()
    setup = SubmoduleConfig(client)
    assert setup.validate_base(product, repo) == first
    fake_git.prepare(repo, "checkout", "-q", "--detach", second)
    paths = setup.pin(product, repo, base_revision=first, target_revision=second)
    assert client.commit(product, "Update layer", paths=paths)
    assert setup.get_declared_revision(product, repo) == second


def test_submodule_pin_rejects_drift_and_unrelated_changes(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    setup = SubmoduleConfig(fake_git.client())
    fake_git.prepare(repo, "checkout", "-q", "--detach", second)
    with pytest.raises(RuntimeError, match="clean|declaration"):
        setup.validate_base(product, repo)
    with pytest.raises(RuntimeError, match="declaration changed"):
        setup.pin(product, repo, base_revision=second, target_revision=second)
    (product / "unrelated").write_text("do not stage", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unrelated changes"):
        setup.pin(product, repo, base_revision=first, target_revision=second)
    assert fake_git.prepare(product, "diff", "--cached", "--name-only") == ""


def test_submodule_pin_rejects_dirty_checkout(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    fake_git.prepare(repo, "checkout", "-q", "--detach", second)
    (repo / "recipe").write_text("dirty", encoding="utf-8")
    with pytest.raises(RuntimeError, match="not clean"):
        SubmoduleConfig(fake_git.client()).pin(
            product, repo, base_revision=first, target_revision=second
        )


def test_submodule_pin_rejects_previously_staged_gitlink(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    fake_git.prepare(repo, "checkout", "-q", "--detach", second)
    fake_git.prepare(product, "add", "layers/meta")
    with pytest.raises(RuntimeError, match="already staged"):
        SubmoduleConfig(fake_git.client()).pin(
            product, repo, base_revision=first, target_revision=second
        )


def test_submodule_pin_rejects_symbolic_target(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, _ = submodule
    with pytest.raises(RuntimeError, match="full Git object ID"):
        SubmoduleConfig(fake_git.client()).pin(
            product, repo, base_revision=first, target_revision="HEAD"
        )


def test_submodule_requires_gitmodules_definition(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, _, _ = submodule
    (product / ".gitmodules").unlink()
    with pytest.raises(RuntimeError, match="No unique submodule definition"):
        SubmoduleConfig(fake_git.client()).get_declared_revision(product, repo)


def test_submodule_reports_declared_tracked_branch(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, _, _ = submodule
    gitmodules = product / ".gitmodules"
    lines = gitmodules.read_text(encoding="utf-8").splitlines()
    lines.insert(2, "\tbranch = scarthgap")
    gitmodules.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert (
        SubmoduleConfig(fake_git.client()).get_tracked_branch(product, repo)
        == "scarthgap"
    )


def _downstream_manager(
    product: Path, repo: Path
) -> tuple[DownstreamLayerManager, Workspace]:
    git_client = fake_git.client()
    resolver = Mock(spec=LayerSetupManager)
    resolver.resolve.return_value = LayerRepository(
        repo, repo, SubmoduleConfig(git_client)
    )
    config = PatcherConfig(
        upstream_layers={"meta-example": UpstreamLayerPatcherConfig(writable=True)}
    )
    fake_git.prepare(repo, "config", "user.email", "test@example.com")
    fake_git.prepare(repo, "config", "user.name", "Test")
    workspace = Workspace(product, product, product / ".state", {})
    return DownstreamLayerManager(git_client, resolver, config), workspace


def test_downstream_change_publishes_layer_commit_before_staging_pin(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, _ = submodule
    manager, workspace = _downstream_manager(product, repo)
    change = manager.prepare(workspace, "meta-example", "bb-remediate/fix")
    (repo / "recipe").write_text("fixed", encoding="utf-8")
    revision = change.commit([Path("recipe")], "Fix recipe")
    assert revision != first
    assert change.publish_and_pin() == [Path("layers/meta")]
    assert (
        fake_git.prepare(product.parent / "source", "rev-parse", "bb-remediate/fix")
        == revision
    )
    assert (
        fake_git.client().submodule_revision(product, Path("layers/meta"), staged=True)
        == revision
    )


def test_downstream_change_cherry_picks_only_approved_files(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, _, upstream = submodule
    manager, workspace = _downstream_manager(product, repo)
    change = manager.prepare(workspace, "meta-example", "bb-remediate/fix")
    with pytest.raises(RuntimeError, match="outside the approved scope"):
        change.cherry_pick(upstream, [Path("different-recipe")])
    revision = change.cherry_pick(upstream, [Path("recipe")])
    change.publish_and_pin()
    assert (
        fake_git.prepare(product.parent / "source", "rev-parse", "bb-remediate/fix")
        == revision
    )
    assert (repo / "recipe").read_text(encoding="utf-8") == "second"


def test_downstream_change_never_overwrites_existing_remote_branch(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, _ = submodule
    source = product.parent / "source"
    fake_git.prepare(source, "branch", "bb-remediate/fix", first)
    manager, workspace = _downstream_manager(product, repo)
    change = manager.prepare(workspace, "meta-example", "bb-remediate/fix")
    (repo / "recipe").write_text("fixed", encoding="utf-8")
    change.commit([Path("recipe")], "Fix recipe")
    with pytest.raises(RuntimeError, match="publish new layer branch"):
        change.publish_and_pin()
    assert fake_git.prepare(source, "rev-parse", "bb-remediate/fix") == first
    assert (
        fake_git.client().submodule_revision(product, Path("layers/meta"), staged=True)
        == first
    )


def test_downstream_change_rejects_mismatched_push_url(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, _, _ = submodule
    manager, workspace = _downstream_manager(product, repo)
    fake_git.prepare(
        repo, "remote", "set-url", "--push", "origin", str(product / "other")
    )
    with pytest.raises(RuntimeError, match="origin does not match"):
        manager.prepare(workspace, "meta-example", "bb-remediate/fix")
