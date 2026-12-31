from pathlib import Path

import pytest

from bb_remediate import cli
from bb_remediate.adapters.agents import AgentCLIType
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig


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
            if received == config
            else pytest.fail("configuration was not passed to remediator")
        ),
    )

    assert cli.main(["assess", "--config", "workflow.yaml"]) == 0
    assert remediator.called


def test_dryrun_is_passed_through_the_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    received: list[WorkflowConfig] = []

    class RemediatorStub:
        def assess(self) -> bool:
            return True

        patch = run = assess

    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[Path(".")],
        product_layer=Path("layer"),
        sbom_path=Path("sbom"),
        product_context=Path("context"),
        product_name="test-product",
        product_variant="test-variant",
    )
    monkeypatch.setattr(cli, "load_workflow_config", lambda path: config)
    monkeypatch.setattr(
        cli,
        "_create_remediator",
        lambda value: received.append(value) or RemediatorStub(),
    )

    assert cli.main(["--dryrun", "assess", "-c", "workflow.yaml"]) == 0
    assert received[0].dry_run is True
    assert config.dry_run is False


def test_remediator_configures_upstream_patcher_trust(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[bool] = []
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "layer",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        agent_config=AgentConfig(provider="openai", model="test-model"),
        agent_cli=AgentCLIType.CODEX,
        upstream_backport_trust=False,
    )

    monkeypatch.setattr(
        cli,
        "OpenEmbeddedPatcher",
        lambda received, *, trust: captured.append(trust) or object(),
    )
    monkeypatch.setattr(cli, "Remediator", lambda *args: object())

    cli._create_remediator(config)

    assert captured == [False]
