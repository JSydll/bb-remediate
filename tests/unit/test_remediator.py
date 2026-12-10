import json
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.patch_scheduler import (
    OnPatchCompleted,
    OnPatchRequested,
    OnTaskStarted,
    OnWorkspaceRequested,
    PatchTask,
)
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import (
    LayerPackageVersion,
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workflow_config import WorkflowConfig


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
        packages=[],
        remediation_record=LayerRemediationRecord(
            layer="meta-product",
            current_revision="old",
            recommended_revision="new",
            rationale="Provides the required fixes",
            side_effects="No known side effects",
            affected_vulnerabilities=["CVE-package-a"],
        ),
    )


def make_remediator(
    workspace: Path,
    *,
    tasks: list[PackageRemediationTask] | None = None,
) -> tuple[Remediator, Mock, Mock, Mock, Mock, Mock, Mock]:
    config = make_config(workspace)
    workspace_manager = Mock()
    workspace_manager.integration_workspace = workspace
    workspace_manager.review_workspace.side_effect = lambda value: nullcontext(value)
    workspace_manager.get_workspace.return_value = workspace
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

    assessment_engine = Mock()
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
    workspace_manager.workspace_for_task.assert_not_called()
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
        _,
        patch_engine,
        _,
        pr_backend,
        _,
    ) = make_remediator(tmp_path, tasks=[task])
    task.strategy_review_needed = True
    task.strategy_review_reason = "Approved strategy is unavailable."
    workspace_manager.create_strategy_review_branch.return_value = (
        "bb-remediate/assessment/strategy/package-a-12345678"
    )
    patch_engine.patch_package.return_value = False

    assert not remediator._patch_one(task, tmp_path)

    workspace_manager.create_strategy_review_branch.assert_called_once_with(
        task,
        tmp_path,
    )
    workspace_manager.publish_branch.assert_called_once_with(
        task,
        tmp_path,
        "bb-remediate/assessment/strategy/package-a-12345678",
    )
    args = pr_backend.create_pull_request.call_args.args
    assert args[1] == "bb-remediate/assessment/strategy/package-a-12345678"
    assert args[3] == "Updated strategy proposal for package-a"
    assert "Approved strategy is unavailable." in args[4]


def test_failed_patch_without_review_does_not_create_review_workspace(tmp_path: Path) -> None:
    task = make_task("package-a", "HIGH")
    remediator, manager, _, patch_engine, _, _, _ = make_remediator(tmp_path, tasks=[task])
    patch_engine.patch_package.return_value = False
    assert not remediator._patch_one(task, tmp_path)
    manager.review_workspace.assert_not_called()
    manager.publish_branch.assert_not_called()


def test_failed_reassessment_persistence_is_not_published(tmp_path: Path, caplog) -> None:
    task = make_task("package-a", "HIGH")
    remediator, manager, assessment, patch_engine, _, backend, _ = make_remediator(
        tmp_path, tasks=[task]
    )
    task.strategy_review_needed = True
    task.fixed_version_review_originals = {next(iter(task.records)): ""}
    manager.create_reassessment_branch.return_value = "review-branch"
    assessment.persist_reassessment_records.return_value = None
    patch_engine.patch_package.return_value = False
    assert not remediator._patch_one(task, tmp_path)
    manager.publish_branch.assert_not_called()
    backend.create_pull_request.assert_not_called()
    assert "Unable to publish reassessment" in caplog.text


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
    workspace_manager.workspace_for_task.assert_not_called()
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
    workspace_manager.collect_on_staging.side_effect = lambda task, _workspace, **_kwargs: (
        events.append(f"collect:{task.name}") or True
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
    layer_task.packages = [
        LayerPackageVersion(
            recipe="package-a",
            current_version="1.0",
            first_fixed_versions={},
        )
    ]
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
    workspace_manager.collect_layer_on_staging.side_effect = lambda _task, _workspace, **_kwargs: (
        events.append("collect-layer") or True
    )
    workspace_manager.collect_on_staging.side_effect = lambda _task, _workspace, **_kwargs: (
        events.append("collect-package") or True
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
) -> None:
    task = make_task("package-a", "CRITICAL")
    remediator, _, _, patch_engine, bitbake, pr_backend, task_factory = make_remediator(
        tmp_path, tasks=[task]
    )
    task_factory.create_patch_tasks.return_value = [task]
    patch_engine.patch_package.return_value = True
    bitbake.build_image.return_value = False

    assert not remediator.patch()

    order_file = remediator.config.state_dir / "patch-order.json"
    order = json.loads(order_file.read_text(encoding="utf-8"))
    assert order == [
        {
            "sequence": 1,
            "task": "package-a",
            "branch": "bb-remediate/patch/package-a",
            "status": "pending",
            "feature_head": "feature-head",
            "staging_head": "",
        }
    ]
    pr_backend.create_pull_request.assert_not_called()


@pytest.mark.parametrize("failure", ["fetch", "missing-ref", "empty-ref", "changed"])
def test_staging_build_fails_closed_when_remote_head_cannot_be_verified(
    tmp_path: Path, failure: str
) -> None:
    task = make_task("package-a", "CRITICAL")
    task.feature_branch = "bb-remediate/patch/package-a"
    remediator, manager, _, _, bitbake, backend, _ = make_remediator(tmp_path)
    if failure == "fetch":
        manager.git.fetch_branch.return_value = False
    elif failure == "missing-ref":
        manager.git.head_commit_at_ref.side_effect = RuntimeError("missing")
    elif failure == "empty-ref":
        manager.git.head_commit_at_ref.return_value = ""
    else:
        manager.git.head_commit_at_ref.return_value = "other-head"

    assert not remediator._integrate_and_publish(task, tmp_path)
    bitbake.build_image.assert_called_once()
    backend.create_pull_request.assert_not_called()
    manager.collect_on_staging.assert_called_once_with(
        task, tmp_path, feature_head="feature-head"
    )


@pytest.mark.parametrize(
    ("predecessor_merged", "predecessor_status"),
    [(True, "merged"), (False, "skipped")],
)
def test_patch_resumes_next_branch_after_predecessor_resolves(
    tmp_path: Path, predecessor_merged: bool, predecessor_status: str
) -> None:
    high = make_task("package-high", "CRITICAL")
    low = make_task("package-low", "LOW")
    (
        remediator,
        workspace_manager,
        _assessment_engine,
        patch_engine,
        _bitbake,
        pr_backend,
        task_factory,
    ) = make_remediator(tmp_path, tasks=[low, high])
    task_factory.create_patch_tasks.return_value = [low, high]
    resume_pending = False
    workspace_manager.patch_branch_name.side_effect = lambda task: (
        f"bb-remediate/patch/{task.name}"
    )

    def prepare_branch(task: PackageRemediationTask, _workspace: Path) -> str:
        task.resume_existing_branch = resume_pending and task is low
        return f"bb-remediate/patch/{task.name}"

    workspace_manager.create_patch_branch.side_effect = prepare_branch
    workspace_manager.rebase_patch_branch.return_value = True
    workspace_manager.collect_on_staging.return_value = True

    assert remediator.patch()
    assert pr_backend.create_pull_request.call_count == 1
    assert pr_backend.create_pull_request.call_args.args[1] == (
        "bb-remediate/patch/package-high"
    )
    assert patch_engine.patch_package.call_count == 2

    resume_pending = True
    pr_backend.list_open.return_value = {}
    pr_backend.is_merged.return_value = predecessor_merged
    patch_engine.patch_package.reset_mock()
    pr_backend.create_pull_request.reset_mock()

    assert remediator.patch()
    assert pr_backend.create_pull_request.call_count == 1
    assert pr_backend.create_pull_request.call_args.args[1] == (
        "bb-remediate/patch/package-low"
    )
    patch_engine.patch_package.assert_not_called()
    workspace_manager.rebase_patch_branch.assert_called_once_with(low, tmp_path)
    order = json.loads(
        (remediator.config.state_dir / "patch-order.json").read_text(
            encoding="utf-8"
        )
    )
    assert order[0]["status"] == predecessor_status


def test_run_stops_if_assessment_fails(tmp_path: Path) -> None:
    task = make_task("package-a", "HIGH")
    remediator, _manager, assessment_engine, patch_engine, *_ = make_remediator(
        tmp_path,
        tasks=[task],
    )
    assessment_engine.assess_packages.return_value = False

    assert not remediator.run()
    patch_engine.patch_package.assert_not_called()
