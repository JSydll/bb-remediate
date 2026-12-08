from pathlib import Path
from unittest.mock import Mock

from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


def make_record(identifier: str, strategy: str) -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id=identifier,
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        first_fixed_version="1.1",
        summary="Finding",
        affected_sources=[],
        recommendation_rationale="",
        threat_model_context="",
        strategy=strategy,
        severity="HIGH",
    )


def test_patch_engine_routes_strategies_with_assigned_workspace(
    tmp_path: Path,
) -> None:
    workspace = Workspace(
        root=tmp_path / "worker",
        build_dir=tmp_path / "worker" / "build",
        state_dir=tmp_path / "state",
        env={},
    )
    upstream = Mock()
    upstream.patch.return_value = True
    code = Mock()
    code.patch.return_value = True
    revision = Mock()
    engine = PatchEngine(
        revision,
        upstream,
        code,
        WorkflowConfig(
            image_name="image",
            workspace_roots=[workspace.root],
            product_layer=tmp_path / "meta-product",
            sbom_path=tmp_path / "sbom.json",
            product_context=tmp_path / "context.json",
            product_name="test-product",
            product_variant="test-variant",
        ),
    )
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={
            "CVE-upstream": make_record("CVE-upstream", "upstream"),
            "CVE-code": make_record("CVE-code", "code"),
        },
        feature_branch="bb-remediate/patch/package-a",
    )

    assert engine.patch_package(task, workspace)

    upstream_task = upstream.patch.call_args.args[0]
    code_task = code.patch.call_args.args[0]
    assert list(upstream_task.records) == ["CVE-upstream"]
    assert list(code_task.records) == ["CVE-code"]
    assert upstream_task.feature_branch == task.feature_branch
    assert code_task.feature_branch == task.feature_branch
    assert upstream.patch.call_args.args[1] is workspace
    assert code.patch.call_args.args[1] is workspace


def test_patch_engine_rejects_unhandled_strategy(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    engine = PatchEngine(Mock(), Mock(), Mock(), Mock())
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={"CVE-unknown": make_record("CVE-unknown", "unknown")},
    )

    assert not engine.patch_package(task, workspace)
