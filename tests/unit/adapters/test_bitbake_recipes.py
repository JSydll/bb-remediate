"""Tests for BitBake recipe verification."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.workspace import Workspace


@pytest.fixture
def recipe_workspace(tmp_path: Path) -> tuple[Mock, Path]:
    bindir = tmp_path / "bitbake" / "bin"
    bindir.mkdir(parents=True)
    executable = bindir / "bitbake"
    executable.write_text("", encoding="utf-8")
    executable.chmod(0o755)
    layer = tmp_path / "meta-example"
    layer.mkdir()
    workspace = Mock(spec=Workspace)
    workspace.env = {"PATH": str(bindir)}
    return workspace, layer


def _result(output: str = "", code: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess([], code, output, "")


def test_verifies_metadata_versions_and_build(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.side_effect = [
        _result(f'PN="curl"\nPV="8.7.1"\nFILE="{layer}/recipes/curl.bb"\n'),
        _result("0\n"),
        _result(""),
    ]
    evidence = BitbakeRecipes().verify(workspace, layer, {"curl": ["8.7.1"]})
    assert evidence == ("curl: 8.7.1; build passed",)
    assert workspace.run.call_args_list[-1].args[0] == ["bitbake", "curl"]


def test_rejects_version_below_fixed_requirement(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.side_effect = [
        _result(f'PN="curl"\nPV="8.0"\nFILE="{layer}/recipes/curl.bb"\n'),
        _result("-1\n"),
    ]
    with pytest.raises(RuntimeError, match="below"):
        BitbakeRecipes().verify(workspace, layer, {"curl": ["8.1"]})
    assert workspace.run.call_count == 2


def test_rejects_recipe_from_a_different_layer(
    recipe_workspace: tuple[Mock, Path], tmp_path: Path
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.1"\nFILE="{tmp_path}/other/curl.bb"\n'
    )
    with pytest.raises(RuntimeError, match="expected layer"):
        BitbakeRecipes().verify(workspace, layer, {"curl": ["8.1"]})
    assert workspace.run.call_count == 1


def test_rejects_recipe_version_different_from_reviewed_target(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.2"\nFILE="{layer}/recipes/curl.bb"\n'
    )
    with pytest.raises(RuntimeError, match="reviewed version"):
        BitbakeRecipes().verify(
            workspace, layer, {"curl": ["8.1"]}, expected_versions={"curl": "8.3"}
        )
    assert workspace.run.call_count == 1
