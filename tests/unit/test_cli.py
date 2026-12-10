"""Tests for CLI startup and command dispatch."""

import logging
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate import cli
from bb_remediate.patching.patcher_config import PatcherConfig
from bb_remediate.remediator import Remediator
from bb_remediate.workflow_config import WorkflowConfig


def test_main_runs_selected_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class RemediatorStub:
        called = False

        def assess(self) -> bool:
            self.called = True
            return True

        def patch(self) -> bool:
            raise AssertionError("patch was not selected")

        def run(self) -> bool:
            raise AssertionError("run was not selected")

    remediator = RemediatorStub()
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[Path(".")],
        product_layer=Path("layer"),
        sbom_path=Path("sbom"),
        product_context=Path("context"),
        product_name="test-product",
        product_variant="test-variant",
        patcher_config=PatcherConfig(strategies=frozenset({"custom_patch"})),
    )
    monkeypatch.setattr(
        cli,
        "load_workflow_config",
        lambda path: (
            config
            if path.name == "workflow.yaml"
            else pytest.fail("unexpected configuration path")
        ),
    )
    monkeypatch.setattr(
        cli,
        "_create_remediator",
        lambda received: (
            remediator
            if received is config
            else pytest.fail("configuration was not passed to remediator")
        ),
    )

    assert cli.main(["assess", "--config", "workflow.yaml"]) == 0
    assert remediator.called


@pytest.mark.parametrize("command", ["assess", "patch", "run"])
@pytest.mark.parametrize(
    ("patching", "expected"),
    [
        (
            "",
            {
                "recipe_version_update_cherrypick",
                "layer_revision_update",
                "package_upgrade",
            },
        ),
        (
            "patching:\n  strategies: [recipe_version_update_cherrypick]\n",
            {"recipe_version_update_cherrypick"},
        ),
        (
            "patching:\n  strategies: [layer_revision_update]\n",
            {"layer_revision_update"},
        ),
        ("patching:\n  strategies: [package_upgrade]\n", {"package_upgrade"}),
        (
            "patching:\n  strategies: [custom_patch]\n  upstream_layers:\n"
            "    meta-example:\n      enabled: [package_upgrade, layer_revision_update]\n",
            {"package_upgrade", "layer_revision_update"},
        ),
        (
            "patching:\n  upstream_layers:\n"
            "    meta-example:\n      enabled: [custom_patch]\n",
            {
                "recipe_version_update_cherrypick",
                "layer_revision_update",
                "package_upgrade",
            },
        ),
    ],
)
def test_main_rejects_enabled_revision_strategies_before_construction(
    command: str,
    patching: str,
    expected: set[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(
        "sbom_path: sbom\nworkspace_roots: [workspace]\nproduct_name: product\n"
        "product_variant: variant\nproduct_layer: layer\nproduct_context: context\n"
        "image_name: image\nbitbake_init_script: null\n" + patching,
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli,
        "_create_remediator",
        lambda config: pytest.fail("remediator must not be constructed"),
    )

    with caplog.at_level(logging.ERROR):
        assert cli.main([command, "--config", str(config_path)]) == 1

    assert not (tmp_path / "workspace").exists()
    assert caplog.messages == [
        "CLI revision strategies have no operations configured: "
        f"{', '.join(sorted(expected))}. "
        "Disable them globally and in layer overrides."
    ]


@pytest.mark.parametrize(
    "patching",
    [
        "patching:\n  strategies: []\n",
        "patching:\n  strategies: [upstream_patch_backport, custom_patch]\n"
        "  upstream_layers:\n    meta-example:\n      enabled: [custom_patch]\n",
        "patching:\n  strategies: []\n  upstream_layers:\n"
        "    meta-example:\n      enabled: [upstream_patch_backport]\n",
    ],
)
def test_main_accepts_nonrevision_strategies(
    patching: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(
        "sbom_path: sbom\nworkspace_roots: [workspace]\nproduct_name: product\n"
        "product_variant: variant\nproduct_layer: layer\nproduct_context: context\n"
        "image_name: image\nbitbake_init_script: null\n" + patching,
        encoding="utf-8",
    )
    remediator = Mock(spec=Remediator)
    remediator.patch.return_value = True
    monkeypatch.setattr(cli, "_create_remediator", lambda config: remediator)

    assert cli.main(["patch", "--config", str(config_path)]) == 0
    remediator.patch.assert_called_once_with()
