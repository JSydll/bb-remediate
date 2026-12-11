"""Tests for product layer setup adapters."""

import subprocess
from pathlib import Path

import pytest

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.submodules import SubmoduleLayerSetup


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def submodule(tmp_path: Path) -> tuple[Path, Path, str, str]:
    source = tmp_path / "source"
    source.mkdir()
    git(source, "init", "-q")
    git(source, "config", "user.email", "test@example.com")
    git(source, "config", "user.name", "Test")
    (source / "recipe").write_text("first", encoding="utf-8")
    git(source, "add", "recipe")
    git(source, "commit", "-qm", "first")
    first = git(source, "rev-parse", "HEAD")
    (source / "recipe").write_text("second", encoding="utf-8")
    git(source, "commit", "-qam", "second")
    second = git(source, "rev-parse", "HEAD")

    product = tmp_path / "product"
    product.mkdir()
    git(product, "init", "-q")
    git(product, "config", "user.email", "test@example.com")
    git(product, "config", "user.name", "Test")
    git(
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
    git(repo, "checkout", "-q", "--detach", first)
    git(product, "add", ".gitmodules", "layers/meta")
    git(product, "commit", "-qm", "add layer")
    return product, repo, first, second


def test_submodule_pin_stages_gitlink_and_commits(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    client = GitClient()
    setup = SubmoduleLayerSetup(client)
    assert setup.validate_base(product, repo) == first
    git(repo, "checkout", "-q", "--detach", second)
    paths = setup.pin(product, repo, base_revision=first, target_revision=second)
    assert client.commit_paths(product, paths, "Update layer")
    assert setup.get_declared_revision(product, repo) == second


def test_submodule_pin_rejects_drift_and_unrelated_changes(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    setup = SubmoduleLayerSetup(GitClient())
    git(repo, "checkout", "-q", "--detach", second)
    with pytest.raises(RuntimeError, match="clean|declaration"):
        setup.validate_base(product, repo)
    with pytest.raises(RuntimeError, match="declaration changed"):
        setup.pin(product, repo, base_revision=second, target_revision=second)
    (product / "unrelated").write_text("do not stage", encoding="utf-8")
    with pytest.raises(RuntimeError, match="unrelated changes"):
        setup.pin(product, repo, base_revision=first, target_revision=second)
    assert git(product, "diff", "--cached", "--name-only") == ""


def test_submodule_pin_rejects_dirty_checkout(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    git(repo, "checkout", "-q", "--detach", second)
    (repo / "recipe").write_text("dirty", encoding="utf-8")
    with pytest.raises(RuntimeError, match="not clean"):
        SubmoduleLayerSetup(GitClient()).pin(
            product, repo, base_revision=first, target_revision=second
        )


def test_submodule_pin_rejects_previously_staged_gitlink(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, second = submodule
    git(repo, "checkout", "-q", "--detach", second)
    git(product, "add", "layers/meta")
    with pytest.raises(RuntimeError, match="already staged"):
        SubmoduleLayerSetup(GitClient()).pin(
            product, repo, base_revision=first, target_revision=second
        )


def test_submodule_pin_rejects_symbolic_target(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, first, _ = submodule
    with pytest.raises(RuntimeError, match="full Git object ID"):
        SubmoduleLayerSetup(GitClient()).pin(
            product, repo, base_revision=first, target_revision="HEAD"
        )


def test_submodule_requires_gitmodules_definition(
    submodule: tuple[Path, Path, str, str],
) -> None:
    product, repo, _, _ = submodule
    (product / ".gitmodules").unlink()
    with pytest.raises(RuntimeError, match="No unique submodule definition"):
        SubmoduleLayerSetup(GitClient()).get_declared_revision(product, repo)
