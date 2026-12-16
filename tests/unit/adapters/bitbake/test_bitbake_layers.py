"""Tests for BitBake layer discovery."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.workspace import Workspace


def test_show_layers_parses_listing(tmp_path: Path) -> None:
    workspace = Mock(spec=Workspace)
    workspace.build_dir = tmp_path
    workspace.run.return_value = subprocess.CompletedProcess(
        [],
        0,
        "NOTE: Starting bitbake server...\n"
        "layer                 path                                      priority\n"
        "========================================================================\n"
        f"core                  {tmp_path}/poky/meta                      5\n"
        "meta-example          ../meta example                            10\n",
        "",
    )
    assert BitbakeLayers().show_layers(workspace) == [
        LayerInfo("core", tmp_path / "poky/meta", 5),
        LayerInfo("meta-example", (tmp_path / "../meta example").resolve(), 10),
    ]
    workspace.run.assert_called_once_with(
        ["bitbake-layers", "show-layers"], capture_output=True
    )


@pytest.mark.parametrize(
    "returncode, output",
    [(1, ""), (0, "unexpected output"), (0, "layer path priority\nbad line\n")],
)
def test_show_layers_rejects_failures(returncode: int, output: str) -> None:
    workspace = Mock(spec=Workspace)
    workspace.run.return_value = subprocess.CompletedProcess(
        [], returncode, output, "error"
    )
    with pytest.raises(RuntimeError):
        BitbakeLayers().show_layers(workspace)
