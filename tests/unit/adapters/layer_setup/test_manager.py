"""Tests for resolving layers with the layer setup manager."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.kas import KasConfig
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.adapters.layer_setup.submodules import SubmoduleConfig
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.workspace import Workspace


@pytest.fixture
def resolver_context(
    tmp_path: Path,
) -> tuple[Workspace, Path, Mock, Mock]:
    root = tmp_path / "product"
    repo = root / "sources" / "collection"
    layer = repo / "meta-example"
    layer.mkdir(parents=True)
    workspace = Workspace(root=root, build_dir=root, state_dir=root / "state", env={})
    git = Mock(spec=GitClient)
    git.repository_root.side_effect = lambda path: (
        repo if Path(path).resolve().is_relative_to(repo) else root
    )
    git.has_submodule_definition.return_value = True
    git.submodule_revision.return_value = "a" * 40
    git.is_tracked.return_value = True
    bitbake = Mock(spec=BitbakeLayers)
    bitbake.show_layers.return_value = [LayerInfo("meta-example", layer, 5)]
    return workspace, repo, git, bitbake


def test_resolves_nested_layer_to_submodule_repository(
    resolver_context: tuple[Workspace, Path, Mock, Mock],
) -> None:
    workspace, repo, git, bitbake = resolver_context
    result = LayerSetupManager(git, bitbake, LayerSetupConfig()).resolve(
        workspace, "meta-example"
    )
    assert result.repo_path == repo
    assert result.layer_path == repo / "meta-example"
    assert isinstance(result.setup, SubmoduleConfig)


def test_rejects_multiple_matching_setup_mechanisms(
    resolver_context: tuple[Workspace, Path, Mock, Mock],
) -> None:
    workspace, _, git, bitbake = resolver_context
    (workspace.root / "kas.yml").write_text(
        "header:\n  version: 14\nrepos:\n  collection:\n"
        "    path: sources/collection\n    url: https://example.com/meta.git\n"
        f"    commit: {'a' * 40}\n",
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="no unique"):
        LayerSetupManager(git, bitbake, LayerSetupConfig()).resolve(
            workspace, "meta-example"
        )


def test_explicit_kas_selection_resolves_ambiguity(
    resolver_context: tuple[Workspace, Path, Mock, Mock],
) -> None:
    workspace, _, git, bitbake = resolver_context
    (workspace.root / "custom.yml").write_text(
        "header:\n  version: 14\nrepos:\n  collection:\n"
        "    path: sources/collection\n    url: https://example.com/meta.git\n"
        f"    commit: {'a' * 40}\n",
        encoding="utf-8",
    )
    config = LayerSetupConfig(type="kas", path=Path("custom.yml"))
    result = LayerSetupManager(git, bitbake, config).resolve(workspace, "meta-example")
    assert isinstance(result.setup, KasConfig)


def test_rejects_duplicate_layer_names(
    resolver_context: tuple[Workspace, Path, Mock, Mock],
) -> None:
    workspace, repo, git, bitbake = resolver_context
    bitbake.show_layers.return_value = [
        LayerInfo("meta-example", repo / "first", 5),
        LayerInfo("meta-example", repo / "second", 6),
    ]
    with pytest.raises(RuntimeError, match="missing or ambiguous"):
        LayerSetupManager(git, bitbake, LayerSetupConfig()).resolve(
            workspace, "meta-example"
        )
