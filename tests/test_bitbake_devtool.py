from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake_devtool import BitbakeDevtool


def test_get_source_tree_reads_devtool_status(tmp_path: Path) -> None:
    source_tree = tmp_path / "workspace" / "sources" / "recipe-name"
    source_tree.mkdir(parents=True)
    workspace = Mock()
    workspace.run.return_value.returncode = 0
    workspace.run.return_value.stdout = (
        f"NOTE: Recipes currently in your workspace:\n  recipe-name: {source_tree}\n"
    )

    assert BitbakeDevtool().get_source_tree(workspace, "recipe-name") == source_tree
    workspace.run.assert_called_once_with(["devtool", "status"], capture_output=True)


def test_get_source_tree_returns_none_when_recipe_is_not_modified() -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = 0
    workspace.run.return_value.stdout = "No recipes currently in your workspace\n"

    assert BitbakeDevtool().get_source_tree(workspace, "recipe-name") is None


def test_get_source_tree_reports_devtool_status_failure() -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = 1
    workspace.run.return_value.stderr = "devtool unavailable"

    with pytest.raises(RuntimeError, match="devtool unavailable"):
        BitbakeDevtool().get_source_tree(workspace, "recipe-name")


@pytest.mark.parametrize("returncode, expected", [(0, True), (1, False)])
def test_run_package_tests_runs_recipe_specific_task(
    returncode: int,
    expected: bool,
) -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = returncode

    assert (
        BitbakeDevtool().run_package_tests(workspace, "recipe-name", "check")
        is expected
    )
    workspace.run.assert_called_once_with(["bitbake", "recipe-name", "-c", "check"])


@pytest.mark.parametrize("returncode, expected", [(0, True), (1, False)])
def test_build_recipe_uses_devtool_workspace(
    returncode: int,
    expected: bool,
) -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = returncode

    assert BitbakeDevtool().build_recipe(workspace, "recipe-name") is expected
    workspace.run.assert_called_once_with(["devtool", "build", "recipe-name"])
