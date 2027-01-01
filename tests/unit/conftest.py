"""Fixtures shared by layer setup and revision strategy tests."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.workspace import Workspace
from tests.helpers import fake_git


@pytest.fixture
def revision_repositories(tmp_path: Path) -> tuple[Workspace, Path, str, str]:
    """Create a product with a pinned layer and an available newer commit."""

    source = tmp_path / "source"
    product = tmp_path / "product"
    source.mkdir()
    product.mkdir()
    for path in (source, product):
        fake_git.prepare(path, "init", "-q")
        fake_git.prepare(path, "config", "user.email", "test@example.com")
        fake_git.prepare(path, "config", "user.name", "Test")
    (source / "curl.bb").write_text("old", encoding="utf-8")
    fake_git.prepare(source, "add", "curl.bb")
    fake_git.prepare(source, "commit", "-qm", "old")
    first = fake_git.prepare(source, "rev-parse", "HEAD")
    (source / "curl.bb").write_text("fixed", encoding="utf-8")
    fake_git.prepare(source, "commit", "-qam", "fixed")
    target = fake_git.prepare(source, "rev-parse", "HEAD")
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
    layer = product / "layers/meta"
    fake_git.prepare(layer, "checkout", "-q", "--detach", first)
    fake_git.prepare(product, "add", ".gitmodules", "layers/meta")
    fake_git.prepare(product, "commit", "-qm", "add layer")
    return Workspace(product, product, product / ".state", {}), layer, first, target


@pytest.fixture
def sync_case(
    revision_repositories: tuple[Workspace, Path, str, str],
) -> tuple[Workspace, Path, str, str, LayerSetupManager]:
    """Provide a layer setup manager and a product with a pinned layer."""
    workspace, layer, first, second = revision_repositories
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo("meta-example", layer, 5)]
    manager = LayerSetupManager(fake_git.client(), layers, LayerSetupConfig())
    return workspace, layer, first, second, manager
