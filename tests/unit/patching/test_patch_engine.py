from pathlib import Path
from unittest.mock import Mock

from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patcher_config import PatcherConfig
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
            "CVE-upstream": make_record("CVE-upstream", "upstream_patch_backport"),
            "CVE-code": make_record("CVE-code", "custom_patch"),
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


def test_patch_engine_does_not_run_disabled_package_patcher(
    tmp_path: Path,
) -> None:
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    upstream = Mock()
    code = Mock()
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        patcher_config=PatcherConfig(strategies=frozenset()),
    )
    engine = PatchEngine(Mock(), upstream, code, config)
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={
            "CVE-upstream": make_record("CVE-upstream", "upstream_patch_backport")
        },
    )

    assert not engine.patch_package(task, workspace)

    upstream.patch.assert_not_called()
    code.patch.assert_not_called()


def test_disabled_strategy_is_proposed_for_review_without_execution(
    tmp_path: Path,
) -> None:
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    record = make_record("CVE-upstream", "upstream_patch_backport")
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={record.vulnerability_id: record},
    )
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        patcher_config=PatcherConfig(strategies=frozenset({"custom_patch"})),
    )
    upstream = Mock()
    code = Mock()
    engine = PatchEngine(Mock(), upstream, code, config)

    result = engine.patch_package(task, workspace)
    assert not result
    assert result.changes[0].strategy == "custom_patch"
    assert record.strategy == "upstream_patch_backport"
    upstream.patch.assert_not_called()
    code.patch.assert_not_called()


def test_failed_upstream_patch_proposes_custom_strategy(tmp_path: Path) -> None:
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    record = make_record("CVE-1", "upstream_patch_backport")
    task = PackageRemediationTask("package-a", "meta-product", "1.0", {"CVE-1": record})
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
    )
    upstream = Mock()
    upstream.patch.return_value = False
    code = Mock()

    result = PatchEngine(Mock(), upstream, code, config).patch_package(task, workspace)
    assert not result
    assert result.changes[0].strategy == "custom_patch"
    assert record.strategy == "upstream_patch_backport"
    code.patch.assert_not_called()
