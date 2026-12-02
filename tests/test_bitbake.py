from unittest.mock import Mock

import pytest

from bb_remediate.workspace.bitbake import Bitbake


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
