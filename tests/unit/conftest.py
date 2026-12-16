"""Fixtures shared by layer setup and revision strategy tests."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.workspace import Workspace


@pytest.fixture
def revision_repositories(tmp_path: Path) -> tuple[Workspace, Path, str, str]:
    """Create a product with a pinned layer and an available newer commit."""

    def git(path: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=path, check=True, capture_output=True, text=True
        ).stdout.strip()

    source = tmp_path / "source"
    product = tmp_path / "product"
    source.mkdir()
    product.mkdir()
    for path in (source, product):
        git(path, "init", "-q")
        git(path, "config", "user.email", "test@example.com")
        git(path, "config", "user.name", "Test")
    (source / "curl.bb").write_text("old", encoding="utf-8")
    git(source, "add", "curl.bb")
    git(source, "commit", "-qm", "old")
    first = git(source, "rev-parse", "HEAD")
    (source / "curl.bb").write_text("fixed", encoding="utf-8")
    git(source, "commit", "-qam", "fixed")
    target = git(source, "rev-parse", "HEAD")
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
    layer = product / "layers/meta"
    git(layer, "checkout", "-q", "--detach", first)
    git(product, "add", ".gitmodules", "layers/meta")
    git(product, "commit", "-qm", "add layer")
    return Workspace(product, product, product / ".state", {}), layer, first, target


@pytest.fixture
def sync_case(
    revision_repositories: tuple[Workspace, Path, str, str],
) -> tuple[Workspace, Path, str, str, LayerSetupManager]:
    """Provide a layer setup manager and a product with a pinned layer."""
    workspace, layer, first, second = revision_repositories
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo("meta-example", layer, 5)]
    manager = LayerSetupManager(GitClient(), layers, LayerSetupConfig())
    return workspace, layer, first, second, manager
