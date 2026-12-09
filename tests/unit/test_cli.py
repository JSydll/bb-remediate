from pathlib import Path

import pytest

from bb_remediate import cli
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
