"""Tests for BitBake adapter operations."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake import Bitbake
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


@pytest.mark.parametrize("returncode, expected", [(0, True), (1, False)])
def test_run_ptests_uses_configured_test_image(
    returncode: int,
    expected: bool,
) -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = returncode

    assert Bitbake().run_ptests(workspace, "product-image") is expected
    workspace.run.assert_called_once_with(
        ["bitbake", "product-image", "-c", "testimage"]
    )


@pytest.mark.parametrize("returncode, expected", [(0, True), (1, False)])
def test_build_runs_bitbake_target(returncode: int, expected: bool) -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = returncode

    assert Bitbake().build(workspace, "curl") is expected
    workspace.run.assert_called_once_with(["bitbake", "curl"])


@pytest.mark.parametrize(
    ("recipe", "expected_command"),
    [(None, ["bitbake", "-e"]), ("curl", ["bitbake", "-e", "curl"])],
)
def test_get_environment_supports_global_and_recipe_metadata(
    recipe: str | None, expected_command: list[str]
) -> None:
    workspace = Mock(spec=Workspace)
    workspace.run.return_value = _result('PN="curl"\n')

    assert Bitbake().get_environment(workspace, recipe) == 'PN="curl"\n'
    workspace.run.assert_called_once_with(expected_command, capture_output=True)


def test_verifies_metadata_versions_without_building(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.7.1"\nFILE="{layer}/recipes/curl.bb"\n'
    )
    evidence = Bitbake().verify_recipe_versions(workspace, layer, {"curl": ["8.7.1"]})
    assert evidence == ("curl: 8.7.1; version requirements passed",)
    workspace.run.assert_called_once_with(
        ["bitbake", "-e", "curl"], capture_output=True
    )


@pytest.mark.parametrize("requirements", [{}, {"curl": []}, {"curl": [""]}])
def test_rejects_missing_version_requirements(
    recipe_workspace: tuple[Mock, Path], requirements: dict[str, list[str]]
) -> None:
    workspace, layer = recipe_workspace

    with pytest.raises(RuntimeError, match="fixed-version requirements"):
        Bitbake().verify_recipe_versions(workspace, layer, requirements)
    workspace.run.assert_not_called()


def test_rejects_version_below_fixed_requirement(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.0"\nFILE="{layer}/recipes/curl.bb"\n'
    )
    with pytest.raises(RuntimeError, match="below"):
        Bitbake().verify_recipe_versions(workspace, layer, {"curl": ["8.1"]})
    workspace.run.assert_called_once_with(
        ["bitbake", "-e", "curl"], capture_output=True
    )


def test_rejects_semver_prerelease_below_final_release(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.1.0rc1"\nFILE="{layer}/recipes/curl.bb"\n'
    )

    with pytest.raises(RuntimeError, match="below"):
        Bitbake().verify_recipe_versions(workspace, layer, {"curl": ["8.1.0"]})


def test_rejects_unparseable_recipe_version(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="not-a-version"\nFILE="{layer}/recipes/curl.bb"\n'
    )

    with pytest.raises(RuntimeError, match="Unable to compare"):
        Bitbake().verify_recipe_versions(workspace, layer, {"curl": ["8.1.0"]})


def test_rejects_recipe_from_a_different_layer(
    recipe_workspace: tuple[Mock, Path], tmp_path: Path
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.1"\nFILE="{tmp_path}/other/curl.bb"\n'
    )
    with pytest.raises(RuntimeError, match="expected layer"):
        Bitbake().verify_recipe_versions(workspace, layer, {"curl": ["8.1"]})
    assert workspace.run.call_count == 1


def test_rejects_recipe_version_different_from_reviewed_target(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace
    workspace.run.return_value = _result(
        f'PN="curl"\nPV="8.2"\nFILE="{layer}/recipes/curl.bb"\n'
    )
    with pytest.raises(RuntimeError, match="reviewed version"):
        Bitbake().verify_recipe_versions(
            workspace, layer, {"curl": ["8.1"]}, expected_versions={"curl": "8.3"}
        )
    workspace.run.assert_called_once_with(
        ["bitbake", "-e", "curl"], capture_output=True
    )


def test_rejects_incomplete_reviewed_versions(
    recipe_workspace: tuple[Mock, Path],
) -> None:
    workspace, layer = recipe_workspace

    with pytest.raises(RuntimeError, match="cover every recipe"):
        Bitbake().verify_recipe_versions(
            workspace, layer, {"curl": ["8.1"]}, expected_versions={}
        )
    workspace.run.assert_not_called()
