"""Tests for remediation workflow orchestration."""

import json
from pathlib import Path
from unittest.mock import Mock, call

import pytest
import yaml

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching import PatchResult, RemediationRecordChange
from bb_remediate.patching.patch_scheduler import (
    OnPatchCompleted,
    OnPatchRequested,
    OnTaskStarted,
    OnWorkspaceRequested,
    PatchTask,
)
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import (
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace_manager import WorkspaceManager


class InlinePatchScheduler:
    def __init__(
        self,
        *,
        workspace_for_task: OnWorkspaceRequested,
        prepare_task: OnTaskStarted,
        patch_task: OnPatchRequested,
        integrate_task: OnPatchCompleted,
    ) -> None:
        self.workspace_for_task = workspace_for_task
        self.prepare_task = prepare_task
        self.patch_task = patch_task
        self.integrate_task = integrate_task

    def run(self, tasks: list[PatchTask]) -> bool:
        for task in tasks:
            workspace = self.workspace_for_task(task)
            if not self.prepare_task(task, workspace):
                return False
            if not self.patch_task(task, workspace):
                return False
            if not self.integrate_task(task, workspace):
                return False
        return True


def make_config(workspace: Path) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[workspace],
        product_layer=Path("meta-product"),
        sbom_path=Path("sbom.spdx.json"),
        product_context=Path("context.json"),
        product_name="test-product",
        product_variant="test-variant",
        state_dir=workspace / ".state",
    )


def make_record(
    identifier: str,
    severity: str = "LOW",
    assessment_status: str | None = None,
) -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id=identifier,
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        first_fixed_version="",
        summary="Finding summary",
        affected_sources=[],
        recommendation_rationale="Assessment rationale",
        threat_model_context="Threat context",
        strategy="custom_patch",
        severity=severity,
        assessment_status=assessment_status,
        source_path=Path(f"remediation-records/{identifier}.yaml"),
    )


def make_task(recipe: str, severity: str) -> PackageRemediationTask:
    record = make_record(f"CVE-{recipe}", severity)
    record.recipe = recipe
    return PackageRemediationTask(
        name=recipe,
        layer="meta-product",
        current_version="1.0",
        records={record.vulnerability_id: record},
    )


def make_layer_task() -> LayerRemediationTask:
    return LayerRemediationTask(
        name="meta-product",
        remediation_record=LayerRemediationRecord(
            layer="meta-product",
            current_revision="old",
            recommended_revision="new",
            rationale="Provides the required fixes",
            side_effects="No known side effects",
            affected_vulnerabilities=["CVE-package-a"],
            source_path=Path("remediation-records/layer-meta-product.yaml"),
        ),
    )


def make_remediator(
    workspace: Path,
    *,
    tasks: list[PackageRemediationTask] | None = None,
) -> tuple[Remediator, Mock, Mock, Mock, Mock, Mock, Mock]:
    config = make_config(workspace)
    workspace_manager = Mock(spec=WorkspaceManager)
    workspace_manager.integration_workspace = workspace
    workspace_manager.integration_context = workspace
    workspace_manager.git = Mock(spec=GitClient)
    workspace_manager.get_workspace.return_value = workspace
    workspace_manager.discard_unpublished_work.return_value = True
    workspace_manager.create_assessment_branch.return_value = (
        "bb-remediate/assessment/package-a"
    )
    workspace_manager.create_layer_assessment_branch.return_value = (
        "bb-remediate/assessment/layer/meta-product"
    )
    workspace_manager.create_patch_branch.side_effect = lambda task, _workspace: (
        f"bb-remediate/patch/{task.name}"
    )
    workspace_manager.create_layer_patch_branch.return_value = (
        "bb-remediate/patch/layer/meta-product"
    )
    workspace_manager.collect_on_staging.return_value = True
    workspace_manager.collect_layer_on_staging.return_value = True
    workspace_manager.publish_branch.return_value = True
    workspace_manager.ensure_clean_state.return_value = True
    workspace_manager.recreate_staging_branch.return_value = True
    workspace_manager.cleanup_completed_branches.return_value = True
    workspace_manager.git.head_commit.return_value = "feature-head"
    workspace_manager.git.head_commit_at_ref.return_value = "feature-head"
    workspace_manager.git.fetch_branch.return_value = True
    workspace_manager.git.list_remote_branches.return_value = []
    workspace_manager.git.read_file_at_ref.return_value = "approved"
    workspace_manager.get_reassessment_branch_name.side_effect = lambda task: (
        f"bb-remediate/assessment/strategy/{task.name}"
    )
    workspace_manager.get_patch_branch_name.side_effect = lambda task: (
        f"bb-remediate/patch/layer/{task.name}"
        if isinstance(task, LayerRemediationTask)
        else f"bb-remediate/patch/{task.name}"
    )

    assessment_engine = Mock(spec=AssessmentEngine)
    assessment_engine.assess_packages.return_value = True
    assessment_engine.assess_layers.return_value = True
    assessment_engine.persist_package_records.return_value = [
        Path("remediation-records/package-a-CVE-package-a.yaml")
    ]
    assessment_engine.persist_layer_record.return_value = [
        Path("remediation-records/layer-meta-product.yaml")
    ]
    patch_engine = Mock()
    patch_engine.patch_package.return_value = True
    patch_engine.patch_layer.return_value = True
    bitbake = Mock()
    bitbake.build_image.return_value = True
    pr_backend = Mock()
    pr_backend.list_open.return_value = {}
    pr_backend.list_all.return_value = {}
    pr_backend.create_pull_request.return_value = "assessment-pr"
    pr_backend.create_pull_request.return_value = "patch-pr"
    task_factory = Mock()
    task_factory.create_assessment_tasks.return_value = tasks or []
    task_factory.create_patch_tasks.return_value = tasks or []
    task_factory.create_layer_tasks.return_value = []
    scheduler_factory = Mock()
    scheduler_factory.get_scheduler.side_effect = lambda **callbacks: (
        InlinePatchScheduler(
            workspace_for_task=callbacks["request_workspace"],
            prepare_task=callbacks["prepare_task"],
            patch_task=callbacks["request_patch"],
            integrate_task=callbacks["complete_task"],
        )
    )

    remediator = Remediator(
        config,
        workspace_manager,
        assessment_engine,
        patch_engine,
        bitbake,
        pr_backend,
        task_factory,
        scheduler_factory,
    )
    return (
        remediator,
        workspace_manager,
        assessment_engine,
        patch_engine,
        bitbake,
        pr_backend,
        task_factory,
    )


def test_assess_creates_review_pr_for_every_assessment_result(
    tmp_path: Path,
) -> None:
    task = make_task("package-a", "HIGH")
    affected = make_record("CVE-affected", assessment_status="affected")
    ignored = make_record("CVE-ignored", assessment_status="not_affected")
    pending = make_record("CVE-pending", assessment_status="under_investigation")
    task.records = {
        affected.vulnerability_id: affected,
        ignored.vulnerability_id: ignored,
        pending.vulnerability_id: pending,
    }
    (
        remediator,
        workspace_manager,
        assessment_engine,
        _,
        _,
        pr_backend,
        _,
    ) = make_remediator(tmp_path, tasks=[task])

    assert remediator.assess()

    workspace_manager.create_assessment_branch.assert_called_once_with(task, tmp_path)
    workspace_manager.ensure_clean_state.assert_called_once_with()
    workspace_manager.get_workspace.assert_called_once_with(task)
    assessment_engine.assess_packages.assert_called_once_with([task])
    pr_backend.create_pull_request.assert_called_once()
    args = pr_backend.create_pull_request.call_args.args
    assert args[:3] == (
        tmp_path,
        "bb-remediate/assessment/package-a",
        "main",
    )
    assert args[4] == (
        "Assessment results for every finding in package-a:\n\n"
        "- CVE-affected\n- CVE-ignored\n- CVE-pending\n\n"
        "Proposed strategies:\n\n"
        "- CVE-affected: custom_patch\n"
        "- CVE-ignored: custom_patch\n"
        "- CVE-pending: custom_patch"
    )
    assert "CVE-affected" in args[4]
    assert "CVE-ignored" in args[4]
    assert "CVE-pending" in args[4]
    workspace_manager.commit_paths.assert_called_once()
    paths = workspace_manager.commit_paths.call_args.args[1]
    assert paths == assessment_engine.persist_package_records.return_value


def test_infeasible_strategy_publishes_new_review_proposal(
    tmp_path: Path,
) -> None:
    task = make_task("package-a", "HIGH")
    (
        remediator,
        workspace_manager,
        assessment_engine,
        patch_engine,
        _,
        pr_backend,
        _,
    ) = make_remediator(tmp_path, tasks=[task])
    task.records_commit = "approved-commit"
    workspace_manager.create_reassessment_branch.return_value = (
        "bb-remediate/assessment/strategy/package-a-12345678"
    )
    assessment_engine.persist_updated_package_records.return_value = [
        Path("record.yaml")
    ]
    patch_engine.patch_package.return_value = PatchResult(
        False,
        (
            RemediationRecordChange(
                task.records["CVE-package-a"].source_path,
                task.name,
                task.layer,
                "CVE-package-a",
                "Approved strategy is unavailable.",
                strategy="custom_patch",
            ),
        ),
    )

    assert not remediator._patch_one(task, tmp_path)

    assessment_engine.persist_updated_package_records.assert_called_once_with(
        patch_engine.patch_package.return_value.changes,
        "approved-commit",
        tmp_path,
        workspace_manager.git,
    )
    workspace_manager.create_reassessment_branch.assert_called_once_with(
        task,
        tmp_path,
    )
    workspace_manager.publish_new_review_branch.assert_called_once_with(
        tmp_path,
        "bb-remediate/assessment/strategy/package-a-12345678",
    )
    args = pr_backend.create_pull_request.call_args.args
    assert args[1] == "bb-remediate/assessment/strategy/package-a-12345678"
    assert args[3] == "Updated assessment proposal for package-a"
    assert "Approved strategy is unavailable." in args[4]


def test_dirty_workspace_is_not_patched_or_cleaned(tmp_path: Path) -> None:
    task = make_task("package-a", "HIGH")
    remediator, workspace_manager, _, patch_engine, _, _, _ = make_remediator(tmp_path)
    workspace_manager.ensure_clean_state.return_value = False

    assert not remediator._patch_one(task, tmp_path)

    patch_engine.patch_package.assert_not_called()
    workspace_manager.discard_unpublished_work.assert_not_called()


def test_assess_reviews_layer_before_package_proposals(tmp_path: Path) -> None:
    events: list[str] = []
    package_task = make_task("package-a", "HIGH")
    package_task.records["CVE-package-a"].assessment_status = "affected"
    layer_task = make_layer_task()
    (
        remediator,
        workspace_manager,
        assessment_engine,
        _,
        _,
        pr_backend,
        task_factory,
    ) = make_remediator(tmp_path, tasks=[package_task])
    task_factory.create_layer_tasks.return_value = [layer_task]
    template_dir = tmp_path / "custom-templates"
    template_dir.mkdir()
    (template_dir / "remediator.package_assessment.pr_msg").write_text(
        "Custom package assessment for {task_name}: {finding_ids}",
        encoding="utf-8",
    )
    remediator.config.templates_dir = template_dir
    workspace_manager.create_layer_assessment_branch.side_effect = (
        lambda _task, _workspace: (
            events.append("branch-layer")
            or "bb-remediate/assessment/layer/meta-product"
        )
    )
    workspace_manager.create_assessment_branch.side_effect = lambda _task, _workspace: (
        events.append("branch-package") or "bb-remediate/assessment/package-a"
    )
    workspace_manager.commit_paths.side_effect = lambda _workspace, _paths, message: (
        events.append("commit-layer" if "layer" in message else "commit-package")
        or True
    )
    assessment_engine.persist_layer_record.side_effect = lambda _task, _workspace: (
        events.append("persist-layer")
        or [Path("remediation-records/layer-meta-product.yaml")]
    )
    assessment_engine.persist_package_records.side_effect = lambda _task, _workspace: (
        events.append("persist-package")
        or [Path("remediation-records/package-a-CVE-package-a.yaml")]
    )
    assessment_engine.assess_packages.side_effect = lambda _tasks: (
        events.append("assess-packages") or True
    )
    assessment_engine.assess_layers.side_effect = lambda _tasks: (
        events.append("assess-layers") or True
    )

    def create_pull_request(
        _workspace: Path,
        _branch: str,
        _target: str,
        title: str,
        _body: str,
    ) -> str:
        event = "pr-layer" if title.startswith("Layer") else "pr-package"
        events.append(event)
        return "pr"

    pr_backend.create_pull_request.side_effect = create_pull_request

    assert remediator.assess()
    workspace_manager.create_layer_assessment_branch.assert_called_once_with(
        layer_task, tmp_path
    )
    assert workspace_manager.get_workspace.call_args_list == [
        call(layer_task),
        call(package_task),
    ]
    assert {call.args[0] for call in pr_backend.create_pull_request.call_args_list} == {
        tmp_path
    }
    assert {
        call.args[3]: call.args[4]
        for call in pr_backend.create_pull_request.call_args_list
    } == {
        "Layer assessment proposal for meta-product": (
            "Layer revision assessment for meta-product:\n\n"
            "- Current revision: old\n"
            "- Recommended revision: new\n"
            "- Rationale: Provides the required fixes\n"
            "- Side effects: No known side effects\n"
            "- Findings: CVE-package-a"
        ),
        "Assessment proposal for package-a": (
            "Custom package assessment for package-a: - CVE-package-a"
        ),
    }
    assert events == [
        "assess-packages",
        "assess-layers",
        "branch-layer",
        "persist-layer",
        "commit-layer",
        "pr-layer",
        "branch-package",
        "persist-package",
        "commit-package",
        "pr-package",
    ]


def test_patch_prioritizes_tasks_and_integrates_each_before_next(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    high = make_task("package-high", "CRITICAL")
    low = make_task("package-low", "LOW")
    (
        remediator,
        workspace_manager,
        _assessment_engine,
        patch_engine,
        bitbake,
        pr_backend,
        task_factory,
    ) = make_remediator(tmp_path, tasks=[low, high])
    task_factory.create_patch_tasks.return_value = [low, high]
    workspace_manager.create_patch_branch.side_effect = lambda task, _workspace: (
        events.append(f"branch:{task.name}") or f"bb-remediate/patch/{task.name}"
    )

    def patch_package(task: PackageRemediationTask, _workspace: Path) -> bool:
        assert task.feature_branch == f"bb-remediate/patch/{task.name}"
        events.append(f"patch:{task.name}")
        return True

    patch_engine.patch_package.side_effect = patch_package
    workspace_manager.collect_on_staging.side_effect = (
        lambda task, _workspace, **_kwargs: (
            events.append(f"collect:{task.name}") or True
        )
    )
    bitbake.build_image.side_effect = lambda _workspace, _image: (
        events.append("build") or True
    )
    pr_backend.create_pull_request.side_effect = lambda _workspace, branch, *_args: (
        events.append(f"pr:{branch}") or "pr"
    )

    assert remediator.patch()

    assert [event for event in events if event.startswith("branch:")] == [
        "branch:package-high",
        "branch:package-low",
    ]
    assert {event for event in events if event.startswith("patch:")} == {
        "patch:package-high",
        "patch:package-low",
    }
    assert [
        event for event in events if not event.startswith(("branch:", "patch:"))
    ] == [
        "collect:package-high",
        "build",
        "pr:bb-remediate/patch/package-high",
        "collect:package-low",
        "build",
    ]
    assert workspace_manager.create_patch_branch.call_args_list[0].args == (
        high,
        tmp_path,
    )
    assert workspace_manager.create_patch_branch.call_args_list[1].args == (
        low,
        tmp_path,
    )
    assert high.feature_branch == "bb-remediate/patch/package-high"
    assert low.feature_branch == "bb-remediate/patch/package-low"
    workspace_manager.recreate_staging_branch.assert_called_once_with()
    workspace_manager.cleanup_completed_branches.assert_called_once_with()


def test_patch_applies_layer_revisions_before_package_changes(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    package_task = make_task("package-a", "CRITICAL")
    layer_task = make_layer_task()
    (
        remediator,
        workspace_manager,
        assessment_engine,
        patch_engine,
        bitbake,
        pr_backend,
        task_factory,
    ) = make_remediator(tmp_path, tasks=[package_task])
    task_factory.create_layer_tasks.return_value = [layer_task]
    layer_task.package_tasks = [package_task]
    template_dir = tmp_path / "custom-templates"
    template_dir.mkdir()
    (template_dir / "remediator.package_patch.pr_msg").write_text(
        "Custom package patch for {task_name}: {finding_ids}",
        encoding="utf-8",
    )
    (template_dir / "remediator.layer_patch.pr_msg").write_text(
        "Custom layer patch for {task_name}: {recipes}",
        encoding="utf-8",
    )
    remediator.config.templates_dir = template_dir
    workspace_manager.create_layer_patch_branch.side_effect = lambda _task, _workspace: (
        events.append("branch-layer") or "bb-remediate/patch/layer/meta-product"
    )
    workspace_manager.create_patch_branch.side_effect = lambda _task, _workspace: (
        events.append("branch-package") or "bb-remediate/patch/package-a"
    )

    def patch_layer(task: LayerRemediationTask, _workspace: Path) -> bool:
        assert task.feature_branch == "bb-remediate/patch/layer/meta-product"
        events.append("patch-layer")
        return True

    def patch_package(task: PackageRemediationTask, _workspace: Path) -> bool:
        assert task.feature_branch == "bb-remediate/patch/package-a"
        events.append("patch-package")
        return True

    patch_engine.patch_layer.side_effect = patch_layer
    patch_engine.patch_package.side_effect = patch_package
    workspace_manager.collect_layer_on_staging.side_effect = (
        lambda _task, _workspace, **_kwargs: events.append("collect-layer") or True
    )
    workspace_manager.collect_on_staging.side_effect = (
        lambda _task, _workspace, **_kwargs: events.append("collect-package") or True
    )
    bitbake.build_image.side_effect = lambda _workspace, _image: (
        events.append("build") or True
    )
    pr_backend.create_pull_request.side_effect = lambda _workspace, branch, *_args: (
        events.append("pr-layer" if "layer" in branch else "pr-package") or "pr"
    )

    assert remediator.patch()
    assert [event for event in events if event.startswith("branch-")] == [
        "branch-layer",
        "branch-package",
    ]
    assert [
        event
        for event in events
        if event.startswith(("patch-", "collect-", "build", "pr-"))
    ] == [
        "patch-layer",
        "collect-layer",
        "build",
        "pr-layer",
        "patch-package",
        "collect-package",
        "build",
    ]
    assert layer_task.feature_branch == "bb-remediate/patch/layer/meta-product"
    assert package_task.feature_branch == "bb-remediate/patch/package-a"
    assert {
        call.args[3]: call.args[4]
        for call in pr_backend.create_pull_request.call_args_list
    } == {
        "Layer revision proposal for meta-product": (
            "Custom layer patch for meta-product: - package-a"
        ),
    }
    assessment_engine.assess_layers.assert_not_called()


def test_staging_build_failure_keeps_integrated_branch_order(
    tmp_path: Path,
    patch_order_filename: str,
) -> None:
    task = make_task("package-a", "CRITICAL")
    remediator, _, _, patch_engine, bitbake, pr_backend, task_factory = make_remediator(
        tmp_path, tasks=[task]
    )
    task_factory.create_patch_tasks.return_value = [task]
    patch_engine.patch_package.return_value = True
    bitbake.build_image.return_value = False

    assert not remediator.patch()

    order_file = remediator.config.state_dir / patch_order_filename
    order = json.loads(order_file.read_text(encoding="utf-8"))
    assert order == [
        {
            "sequence": 1,
            "task": "package-a",
            "branch": "bb-remediate/patch/package-a",
            "status": "pending",
            "feature_head": "feature-head",
        }
    ]
    pr_backend.create_pull_request.assert_not_called()


@pytest.mark.parametrize("merged", [True, False])
def test_pending_patch_resumes_after_predecessor_resolves(
    tmp_path: Path, patch_order_filename: str, merged: bool
) -> None:
    high = make_task("package-high", "CRITICAL")
    low = make_task("package-low", "LOW")
    remediator, manager, _, patcher, _, backend, _ = make_remediator(
        tmp_path, tasks=[low, high]
    )
    manager.rebase_patch_branch.return_value = True
    assert remediator.patch()
    assert backend.create_pull_request.call_count == 1
    assert patcher.patch_package.call_count == 2

    def prepare(task: PackageRemediationTask, _workspace: Path) -> str:
        task.is_resumable = task is low
        return f"bb-remediate/patch/{task.name}"

    manager.create_patch_branch.side_effect = prepare
    backend.is_merged.return_value = merged
    backend.create_pull_request.reset_mock()
    patcher.patch_package.reset_mock()

    assert remediator.patch()
    patcher.patch_package.assert_not_called()
    manager.rebase_patch_branch.assert_called_once_with(low, tmp_path)
    assert (
        backend.create_pull_request.call_args.args[1]
        == "bb-remediate/patch/package-low"
    )
    order = json.loads(
        (remediator.config.state_dir / patch_order_filename).read_text(encoding="utf-8")
    )
    assert order[0]["status"] == ("merged" if merged else "skipped")


def test_open_patch_request_blocks_other_pull_requests(
    tmp_path: Path, patch_order_filename: str
) -> None:
    task = make_task("package-a", "HIGH")
    remediator, _, _, _, _, backend, _ = make_remediator(tmp_path, tasks=[task])
    backend.list_open.side_effect = lambda _root, prefix: (
        {"existing-pr": "bb-remediate/patch/other"}
        if prefix == "bb-remediate/patch/"
        else {}
    )
    assert remediator.patch()
    backend.create_pull_request.assert_not_called()
    order = json.loads(
        (remediator.config.state_dir / patch_order_filename).read_text(encoding="utf-8")
    )
    assert order[0]["status"] == "pending"


def test_changed_remote_head_after_build_does_not_open_pull_request(
    tmp_path: Path,
) -> None:
    task = make_task("package-a", "HIGH")
    remediator, manager, _, _, _, backend, _ = make_remediator(tmp_path, tasks=[task])
    manager.git.head_commit_at_ref.return_value = "other-head"
    assert not remediator.patch()
    backend.create_pull_request.assert_not_called()


def test_stale_resumable_patch_is_not_rebased(tmp_path: Path) -> None:
    task = make_task("package-a", "HIGH")
    task.records_commit = "approved"
    task.is_resumable = True
    remediator, manager, _, _, _, _, _ = make_remediator(tmp_path, tasks=[task])
    manager.git.read_file_at_ref.side_effect = lambda _root, ref, _path: (
        "old" if ref == "origin/bb-remediate/patch/package-a" else "current"
    )

    assert not remediator._prepare_patch_task(task, tmp_path)
    manager.rebase_patch_branch.assert_not_called()


def test_open_assessment_blocks_only_affected_package(tmp_path: Path) -> None:
    blocked = make_task("package-a", "HIGH")
    other = make_task("package-b", "LOW")
    remediator, manager, _, patcher, _, backend, _ = make_remediator(
        tmp_path, tasks=[blocked, other]
    )
    branch = "bb-remediate/assessment/package-a"
    backend.list_open.side_effect = lambda _root, prefix: (
        {"pr": branch} if prefix == "bb-remediate/assessment/" else {}
    )
    path = Path("remediation-records/package-a.yaml")
    manager.git.list_changed_files.return_value = [path]
    payload = {
        "vulnerability_id": "CVE-package-a",
        "recipe": "package-a",
        "layer": "meta-product",
        "current_version": "1.0",
        "first_fixed_version": "",
        "summary": "finding",
        "affected_sources": [],
        "recommendation_rationale": "",
        "threat_model_context": "",
        "strategy": "custom_patch",
        "severity": "HIGH",
    }
    manager.git.read_file_at_ref.side_effect = lambda _root, ref, _path: (
        yaml.safe_dump(payload) if ref == f"origin/{branch}" else "approved"
    )

    assert remediator.patch()
    assert [call.args[0].name for call in patcher.patch_package.call_args_list] == [
        "package-b"
    ]


def test_run_stops_if_assessment_fails(tmp_path: Path) -> None:
    task = make_task("package-a", "HIGH")
    remediator, _manager, assessment_engine, patch_engine, *_ = make_remediator(
        tmp_path,
        tasks=[task],
    )
    assessment_engine.assess_packages.return_value = False

    assert not remediator.run()
    patch_engine.patch_package.assert_not_called()
