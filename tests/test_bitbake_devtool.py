from unittest.mock import Mock

import pytest

from bb_remediate.workspace.bitbake_devtool import BitbakeDevtool


@pytest.mark.parametrize("returncode, expected", [(0, True), (1, False)])
def test_build_recipe_uses_devtool_workspace(
    returncode: int,
    expected: bool,
) -> None:
    workspace = Mock()
    workspace.run.return_value.returncode = returncode

    assert BitbakeDevtool().build_recipe(workspace, "recipe-name") is expected
    workspace.run.assert_called_once_with(["devtool", "build", "recipe-name"])
