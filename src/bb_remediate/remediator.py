"""Coordinate assessment, patching, and pull-request publication."""

import json
import logging
from pathlib import Path

from bb_remediate import (
    ASSESSMENT_BRANCH_PREFIX,
    ASSESSMENT_STRATEGY_BRANCH_PREFIX,
    PATCH_BRANCH_PREFIX,
    TEMPLATES_PATH,
)
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.pullrequest_backend import PullRequest, PullRequestBackend
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.remediation_records import (
    REMEDIATION_RECORD_SUFFIXES,
    LayerRemediationRecord,
    RemediationRecord,
    layer_record_from_payload,
    load_record_contents,
    package_record_from_payload,
    records_directory,
)
from bb_remediate.diagnostics import log_data, traced, write_file
from bb_remediate.patching import PatchResult, RemediationRecordChange
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import (
    PatchSchedulerFactory,
    PatchTask,
)
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks import (
    LayerRemediationTask,
    PackageRemediationTask,
    RemediationTaskFactory,
    RemediationTaskVisitor,
    get_ordered_patch_tasks,
)
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace
from bb_remediate.workspace_manager import WorkspaceManager

_PATCH_ORDER_FILE = "patch-order.json"
_PACKAGE_ASSESSMENT_PR_BODY_TEMPLATE = "remediator.package_assessment.pr_msg"
_LAYER_ASSESSMENT_PR_BODY_TEMPLATE = "remediator.layer_assessment.pr_msg"
_PACKAGE_PATCH_PR_BODY_TEMPLATE = "remediator.package_patch.pr_msg"
_LAYER_PATCH_PR_BODY_TEMPLATE = "remediator.layer_patch.pr_msg"
_PACKAGE_PATCH_STRATEGIES = {
    PatcherStrategy.UPSTREAM_PATCH_BACKPORT,
    PatcherStrategy.CUSTOM_PATCH,
}


@traced
class Remediator:
    """Coordinates assessment and patching for one product."""

    def __init__(
        self,
        config: WorkflowConfig,
        workspace_manager: WorkspaceManager,
        assessment_engine: AssessmentEngine,
        patch_engine: PatchEngine,
        bitbake: Bitbake,
        pr_backend: PullRequestBackend,
        task_factory: RemediationTaskFactory,
        patch_scheduler_factory: PatchSchedulerFactory,
    ) -> None:
        """Configure the remediation workflow and its collaborators.

        Args:
            config: Product workflow configuration.
            workspace_manager: Workspace and branch operations.
            assessment_engine: Assessment and record persistence.
            patch_engine: Remediation patch operations.
            bitbake: Build validation.
            pr_backend: Pull-request operations.
            task_factory: Assessment and patch task creation.
            patch_scheduler_factory: Scheduler for patch tasks.
        """
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")
        self.config = config
        self.workspace_manager = workspace_manager
        self.assessment_engine = assessment_engine
        self.patch_engine = patch_engine
        self.bitbake = bitbake
        self.pr_backend = pr_backend
        self.task_factory = task_factory
        self.patch_scheduler_factory = patch_scheduler_factory
        self._patch_order: list[dict[str, str | int]] = []
        self._has_open_patch_pr = False
        self._open_patch_branches: set[str] = set()
        self._open_patch_requests: dict[str, str] = {}
        self._tasks_with_approved_records: list[PackageRemediationTask] = []

        if not self.workspace_manager.cleanup_completed_branches():
            self.logger.error("Unable to clean completed workflow branches")

    def _publish_package_assessment(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace,
    ) -> bool:
        if not task.records:
            return True

        branch = self.workspace_manager.create_assessment_branch(task, workspace)
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        paths = self.assessment_engine.persist_package_records(task, root)
        if paths is None:
            self.logger.error("Unable to persist review records for %s", task.name)
            return False
        if not self.workspace_manager.commit_paths(
            root,
            paths,
            f"Add assessment records for {task.name}",
        ):
            self.logger.error(
                "Unable to commit assessment records for %s",
                task.name,
            )
            return False

        published = self.workspace_manager.publish_branch(task, workspace, branch)
        if not published:
            self.logger.error("Unable to publish assessment branch for %s", task.name)
            return False
        title = f"Assessment proposal for {task.name}"
        body = self._get_package_assessment_body(task)
        return self._open_assessment_pull_request(task, root, branch, title, body)

    def _get_package_assessment_body(self, task: PackageRemediationTask) -> str:
        vulnerability_ids = sorted(task.records)
        strategy_details = "\n".join(
            f"- {identifier}: {record.strategy}"
            for identifier, record in sorted(task.records.items())
        )
        return self._render_template(
            _PACKAGE_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "finding_ids": "\n".join(
                    f"- {identifier}" for identifier in vulnerability_ids
                ),
                "strategy_details": strategy_details,
                "review_note": "",
            },
        )

    def _publish_package_reassessment(
        self,
        task: PackageRemediationTask,
        changes: tuple[RemediationRecordChange, ...],
        base_commit: str,
        workspace: Path,
    ) -> bool:
        branch = self.workspace_manager.create_reassessment_branch(task, workspace)
        paths = self.assessment_engine.persist_updated_package_records(
            changes, base_commit, workspace, self.workspace_manager.git
        )
        if paths is None or not self.workspace_manager.commit_paths(
            workspace, paths, f"Update assessment proposals for {task.name}"
        ):
            return False
        if not self.workspace_manager.publish_new_review_branch(workspace, branch):
            return False
        body = self._get_package_reassessment_body(task, changes)
        return bool(
            self.pr_backend.create_pull_request(
                workspace,
                branch,
                self.config.main_branch,
                f"Updated assessment proposal for {task.name}",
                body,
            )
        )

    def _get_package_reassessment_body(
        self,
        task: PackageRemediationTask,
        changes: tuple[RemediationRecordChange, ...],
    ) -> str:
        return self._render_template(
            _PACKAGE_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "finding_ids": "\n".join(
                    f"- {change.vulnerability_id}" for change in changes
                ),
                "strategy_details": "\n".join(
                    f"- {change.vulnerability_id}: {change.strategy or task.records[change.vulnerability_id].strategy}"
                    for change in changes
                ),
                "review_note": "Renewed assessment review is required: "
                + "\n".join(change.reason for change in changes)
                + "\n\n",
            },
        )

    def _publish_layer_assessment(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        record = task.remediation_record
        if record is None:
            return True

        branch = self.workspace_manager.create_layer_assessment_branch(task, workspace)
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        paths = self.assessment_engine.persist_layer_record(task, root)
        if paths is None:
            return False
        if not self.workspace_manager.commit_paths(
            root,
            paths,
            f"Add layer assessment record for {task.name}",
        ):
            self.logger.error(
                "Unable to commit layer assessment record for %s",
                task.name,
            )
            return False

        if not self.workspace_manager.publish_branch(task, workspace, branch):
            return False
        title = f"Layer assessment proposal for {task.name}"
        body = self._get_layer_assessment_body(task.name, record)
        return self._open_assessment_pull_request(task, root, branch, title, body)

    def _open_assessment_pull_request(
        self, task: PatchTask, root: Path, branch: str, title: str, body: str
    ) -> bool:
        if not self.pr_backend.create_pull_request(
            root,
            branch,
            self.config.main_branch,
            title,
            body,
        ):
            if isinstance(task, LayerRemediationTask):
                self.logger.error(
                    "Unable to open layer assessment pull request for %s", task.name
                )
            else:
                self.logger.error(
                    "Unable to open assessment pull request for %s", task.name
                )
            return False
        return True

    def _get_layer_assessment_body(
        self, task_name: str, record: LayerRemediationRecord
    ) -> str:
        return self._render_template(
            _LAYER_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": task_name,
                "current_revision": record.current_revision,
                "recommended_revision": record.recommended_revision,
                "rationale": record.rationale,
                "side_effects": record.side_effects,
                "finding_ids": ", ".join(sorted(record.affected_vulnerabilities)),
            },
        )

    def assess(self) -> bool:
        """Assess findings and prepare review branches.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        if not self.workspace_manager.ensure_clean_state():
            return False

        tasks = self.task_factory.create_assessment_tasks()
        log_data(self.logger, "Assessment tasks", [(t.layer, t.name) for t in tasks])
        if not tasks:
            return True

        if not self.assessment_engine.assess_packages(tasks):
            self.logger.error("One or more package assessments failed")
            return False

        layer_tasks = self.task_factory.create_layer_tasks(tasks)
        if layer_tasks:
            try:
                self.workspace_manager.enable_layer_synchronization()
            except (OSError, RuntimeError) as error:
                self.logger.error("Unable to synchronize layer checkouts: %s", error)
                return False
            if not self.assessment_engine.assess_layers(
                layer_tasks, self.workspace_manager.get_workspace
            ):
                self.logger.error("One or more layer assessments failed")
                return False

        for task in layer_tasks:
            workspace = self.workspace_manager.get_workspace(task)
            if not self._publish_layer_assessment(task, workspace):
                return False

        for task in tasks:
            workspace = self.workspace_manager.get_workspace(task)
            if not self._publish_package_assessment(task, workspace):
                return False

        return True

    def _prepare_patch_task(
        self,
        task: PatchTask,
        workspace: Workspace,
    ) -> bool:
        recovery_heads: tuple[str, ...] = ()
        if (
            isinstance(task, LayerRemediationTask)
            and isinstance(workspace, Workspace)
            and self.patch_engine.can_continue(task)
        ):
            try:
                recovery_heads = self._get_recovery_heads(task, workspace)
            except (OSError, RuntimeError, TypeError, ValueError) as error:
                self.logger.error("Cannot discover pending work: %s", error)
                return False
        visitor = RemediationTaskVisitor(
            on_package_task=lambda t: self.workspace_manager.create_patch_branch(
                t, workspace
            ),
            on_layer_task=lambda t: (
                self.workspace_manager.create_layer_patch_branch(
                    t, workspace, recovery_heads=recovery_heads
                )
                if recovery_heads
                else self.workspace_manager.create_layer_patch_branch(t, workspace)
            ),
        )
        task.feature_branch = task.accept(visitor)
        if not self._patch_records_are_current(task, workspace):
            return False
        if (
            task.is_resumable
            and task.feature_branch not in self._open_patch_branches
            and not self.workspace_manager.rebase_patch_branch(task, workspace)
        ):
            self.logger.error("Unable to rebase pending patch branch for %s", task.name)
            return False
        return True

    def _get_recovery_heads(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> tuple[str, ...]:
        task.feature_branch = self.workspace_manager.get_patch_branch_name(task)
        git = self.workspace_manager.git
        if git.remote_branch_exists(workspace.root, task.feature_branch):
            return ()
        if not self.patch_engine.has_pending_work(task, workspace):
            return ()
        if not git.fetch_ref(workspace.root, self.config.main_branch):
            raise RuntimeError("Cannot fetch product main branch")
        return (
            git.head_commit_at_ref(workspace.root, f"origin/{self.config.main_branch}"),
        )

    def _patch_records_are_current(self, task: PatchTask, workspace: Workspace) -> bool:
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        packages = self._get_approved_packages_for_task(task)
        records = [
            record for package in packages for record in package.records.values()
        ]
        if isinstance(task, LayerRemediationTask) and task.remediation_record:
            records.append(task.remediation_record)
        if not task.records_commit:
            self.logger.error("Missing approved record commit for %s", task.name)
            return False
        references = [f"origin/{self.config.main_branch}"]
        if task.is_resumable:
            references.append(f"origin/{task.feature_branch}")
        try:
            for record in records:
                path = record.source_path
                if path is None or path.is_absolute() or ".." in path.parts:
                    raise ValueError(f"Invalid record path: {path}")
                approved = self.workspace_manager.git.read_file_at_ref(
                    root, task.records_commit, path
                )
                for reference in references:
                    if (
                        self.workspace_manager.git.read_file_at_ref(
                            root, reference, path
                        )
                        != approved
                    ):
                        raise ValueError(f"Record {path} changed on {reference}")
        except (RuntimeError, ValueError) as error:
            self.logger.error("Cannot patch %s: %s", task.name, error)
            return False
        return True

    def _get_approved_packages_for_task(
        self, task: PatchTask
    ) -> list[PackageRemediationTask]:
        if isinstance(task, PackageRemediationTask):
            return [task]
        return [
            package
            for package in self._tasks_with_approved_records
            if package.layer == task.name
        ]

    def _patch_one(self, task: PatchTask, workspace: Workspace) -> bool:
        continuable = self.patch_engine.can_continue(task)
        if not task.is_resumable and not self.workspace_manager.ensure_clean_state(
            [workspace]
        ):
            self.logger.error("Patch workspace is not clean for %s", task.name)
            return False
        try:
            prior_head = (
                self.workspace_manager.git.head_commit(workspace.root)
                if continuable
                else ""
            )
            product_pr = (
                self._get_checked_product_pull_request(task, workspace, prior_head)
                if continuable
                else None
            )
            result = self._run_patch(task, workspace, continuable)
            if result:
                task.patch_precondition = result.precondition
                if (
                    product_pr
                    and result.precondition
                    and not result.precondition.ready
                    and not product_pr.draft
                ):
                    raise RuntimeError("Product pull request is not safely blocked")
                return self._publish_patch(
                    task, workspace, result.continued, prior_head
                )
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self.logger.error("Cannot patch %s: %s", task.name, error)
            return False
        if result.changes:
            self._publish_patch_reassessments(task, workspace, result.changes)
        return False

    def _run_patch(
        self, task: PatchTask, workspace: Workspace, continuable: bool
    ) -> PatchResult:
        if task.is_resumable and not continuable:
            return PatchResult(True)
        return task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda package: self.patch_engine.patch_package(
                    package, workspace
                ),
                on_layer_task=lambda layer: self.patch_engine.patch_layer(
                    layer, workspace
                ),
            )
        )

    def _get_checked_product_pull_request(
        self, task: PatchTask, workspace: Workspace, expected_head: str
    ) -> PullRequest | None:
        identifier = self._open_patch_requests.get(task.feature_branch or "")
        if not identifier:
            return None
        product_pr = self.pr_backend.get_pull_request(workspace.root, identifier)
        if (
            product_pr.state != "OPEN"
            or product_pr.source_branch != task.feature_branch
            or product_pr.target_branch != self.config.main_branch
            or product_pr.source_revision != expected_head
        ):
            raise RuntimeError("Product pull request is not safely blocked")
        return product_pr

    def _publish_patch(
        self, task: PatchTask, workspace: Workspace, continued: bool, prior_head: str
    ) -> bool:
        if continued:
            if not self.workspace_manager.git.is_clean(workspace.root):
                raise RuntimeError("Product worktree changed during validation")
            published = self.workspace_manager.publish_branch(
                task,
                workspace,
                expected_remote_head=prior_head if task.is_resumable else None,
                only_if_absent=not task.is_resumable,
            )
        else:
            published = self.workspace_manager.publish_branch(task, workspace)
        if not published:
            return False
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        task.feature_head = self.workspace_manager.git.head_commit(root)
        return bool(task.feature_head)

    def _publish_patch_reassessments(
        self,
        task: PatchTask,
        workspace: Workspace,
        changes: tuple[RemediationRecordChange, ...],
    ) -> None:
        try:
            packages = (
                [task]
                if isinstance(task, PackageRemediationTask)
                else task.package_tasks
            )
            package_keys = {(package.layer, package.name) for package in packages}
            if any(
                (change.layer, change.recipe) not in package_keys for change in changes
            ):
                self.logger.error(
                    "Reassessment contains unknown package for %s", task.name
                )
                return
            if not self.workspace_manager.discard_unpublished_work(task, workspace):
                self.logger.error("Unable to discard obsolete patch for %s", task.name)
                return
            root = workspace.root if isinstance(workspace, Workspace) else workspace
            self._publish_reassessments_for_packages(
                packages, changes, task.records_commit, root
            )
        except (OSError, RuntimeError) as error:
            self.logger.error(
                "Unable to publish reassessment for %s: %s", task.name, error
            )

    def _publish_reassessments_for_packages(
        self,
        packages: list[PackageRemediationTask],
        changes: tuple[RemediationRecordChange, ...],
        records_commit: str,
        root: Path,
    ) -> None:
        for package in packages:
            package_changes = tuple(
                change
                for change in changes
                if change.recipe == package.name and change.layer == package.layer
            )
            if package_changes and not self._publish_package_reassessment(
                package, package_changes, records_commit, root
            ):
                self.logger.error("Unable to publish reassessment for %s", package.name)
                break

    def _save_patch_order(self) -> bool:
        path = self.config.state_dir / _PATCH_ORDER_FILE
        try:
            write_file(
                path,
                json.dumps(self._patch_order, indent=2) + "\n",
                self.config,
                atomic=True,
            )
        except OSError as error:
            self.logger.error("Unable to persist patch order to %s: %s", path, error)
            return False
        return True

    def _load_patch_order(self) -> bool:
        path = self.config.state_dir / _PATCH_ORDER_FILE
        if not path.exists():
            self._patch_order = []
            return True
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            self.logger.error("Unable to load patch order from %s: %s", path, error)
            return False
        if not isinstance(loaded, list) or not all(
            isinstance(entry, dict)
            and isinstance(entry.get("task"), str)
            and isinstance(entry.get("branch"), str)
            for entry in loaded
        ):
            self.logger.error("Invalid patch order state in %s", path)
            return False
        branches = [entry["branch"] for entry in loaded]
        if len(set(branches)) != len(branches):
            self.logger.error("Duplicate branches in patch order state %s", path)
            return False
        for entry in loaded:
            if entry.get("status") not in {"pending", "open", "merged", "skipped"}:
                self.logger.warning(
                    "Skipping legacy patch state for manual resolution: %s",
                    entry["branch"],
                )
                entry["status"] = "skipped"
        self._patch_order = loaded
        return True

    def _reconcile_patch_order(self) -> bool:
        workspace = self.workspace_manager.integration_workspace
        open_requests = self.pr_backend.list_open(workspace, PATCH_BRANCH_PREFIX)
        if not isinstance(open_requests, dict) or not all(
            isinstance(pr, str) and pr and isinstance(branch, str) and branch
            for pr, branch in open_requests.items()
        ):
            self.logger.error("Invalid open patch pull-request list")
            return False
        by_branch = {branch: pr for pr, branch in open_requests.items()}
        if len(by_branch) != len(open_requests):
            self.logger.error("Multiple open patch pull requests share a branch")
            return False
        self._has_open_patch_pr = bool(by_branch)
        self._open_patch_branches = set(by_branch)
        self._open_patch_requests = by_branch
        changed = False
        for entry in self._patch_order:
            branch = str(entry["branch"])
            if branch in by_branch:
                entry["status"] = "open"
                entry["pull_request"] = by_branch[branch]
                changed = True
            elif entry.get("status") == "open":
                pull_request = entry.get("pull_request")
                if not isinstance(pull_request, str) or not pull_request:
                    self.logger.error("Missing pull-request identifier for %s", branch)
                    return False
                entry["status"] = (
                    "merged"
                    if self.pr_backend.is_merged(workspace, pull_request)
                    else "skipped"
                )
                changed = True
        return not changed or self._save_patch_order()

    def _record_patch_order(self, task: PatchTask, branch: str) -> bool:
        existing = next(
            (entry for entry in self._patch_order if entry.get("branch") == branch),
            None,
        )
        if existing is not None:
            existing.update(status="pending", feature_head=task.feature_head)
            return self._save_patch_order()
        entry: dict[str, str | int] = {
            "sequence": len(self._patch_order) + 1,
            "task": task.name,
            "branch": branch,
            "status": "pending",
            "feature_head": task.feature_head,
        }
        self._patch_order.append(entry)
        if self._save_patch_order():
            return True
        self._patch_order.pop()
        return False

    def _integrate_and_publish(
        self,
        task: PatchTask,
        workspace: Workspace,
    ) -> bool:
        branch = task.feature_branch
        if branch is None:
            self.logger.error("No patch feature branch prepared for %s", task.name)
            return False

        if not task.feature_head:
            self.logger.error("No published patch head for %s", task.name)
            return False
        if branch not in self._open_patch_branches and not self._record_patch_order(
            task, branch
        ):
            return False
        if not self._collect_and_validate_patch(task, workspace, branch):
            return False
        if self._has_open_patch_pr:
            return self._handle_open_patch_pr(task, workspace, branch)
        if not self._patch_approval_is_current(task, workspace):
            return False
        return self._open_patch_pull_request(task, workspace, branch)

    def _collect_and_validate_patch(
        self, task: PatchTask, workspace: Workspace, branch: str
    ) -> bool:
        collected = task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda t: self.workspace_manager.collect_on_staging(
                    t, workspace, feature_head=task.feature_head
                ),
                on_layer_task=lambda t: self.workspace_manager.collect_layer_on_staging(
                    t, workspace, feature_head=task.feature_head
                ),
            )
        )
        if not collected:
            self.logger.error("Unable to collect %s on staging", task.name)
            return False
        if not self.bitbake.build_image(
            self.workspace_manager.integration_context,
            self.config.image_name,
        ):
            # TODO: Add staging-fix agent
            self.logger.error(
                "Staging image build failed after %s; no staging-fix agent "
                "is configured",
                task.name,
            )
            return False
        git = self.workspace_manager.git
        root = self.workspace_manager.integration_workspace
        if not git.fetch_ref(root, branch):
            self.logger.error("Unable to verify published patch branch %s", branch)
            return False
        if git.head_commit_at_ref(root, f"origin/{branch}") != task.feature_head:
            self.logger.error("Patch branch %s changed after its staging build", branch)
            return False
        return True

    def _handle_open_patch_pr(
        self, task: PatchTask, workspace: Workspace, branch: str
    ) -> bool:
        if (
            branch in self._open_patch_branches
            and task.patch_precondition
            and task.patch_precondition.ready
            and not self._mark_product_pr_ready(task, workspace, branch)
        ):
            return False
        self.logger.info("Patch branch %s is pending another patch PR", branch)
        return True

    def _mark_product_pr_ready(
        self, task: PatchTask, workspace: Workspace, branch: str
    ) -> bool:
        entry = next(
            (item for item in self._patch_order if item["branch"] == branch),
            None,
        )
        pull_request = self._open_patch_requests.get(branch)
        if not isinstance(pull_request, str) or not pull_request:
            self.logger.error("Missing product PR for %s", branch)
            return False
        review = self.pr_backend.get_pull_request(workspace.root, pull_request)
        if (
            review.state != "OPEN"
            or review.source_branch != branch
            or review.target_branch != self.config.main_branch
            or review.source_revision != task.feature_head
        ):
            self.logger.error("Product PR no longer matches %s", branch)
            return False
        if review.draft:
            self.pr_backend.mark_ready(workspace.root, pull_request)
        if entry is None:
            if not self._record_patch_order(task, branch):
                return False
            entry = next(item for item in self._patch_order if item["branch"] == branch)
        entry.update(
            status="open",
            pull_request=pull_request,
            feature_head=task.feature_head,
        )
        if not self._save_patch_order():
            return False
        return self._complete_published_patch(task, workspace, pull_request)

    def _patch_approval_is_current(self, task: PatchTask, workspace: Workspace) -> bool:
        packages = self._get_approved_packages_for_task(task)
        try:
            if self._get_blocked_package_tasks(packages):
                self.logger.warning("Cannot open patch PR while assessment is pending")
                return False
            task_root = (
                workspace.root if isinstance(workspace, Workspace) else workspace
            )
            if not self.workspace_manager.git.fetch_ref(
                task_root, self.config.main_branch
            ):
                return False
            if not self._patch_records_are_current(task, workspace):
                return False
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self.logger.error("Unable to recheck patch approval: %s", error)
            return False
        return True

    def _open_patch_pull_request(
        self, task: PatchTask, workspace: Workspace, branch: str
    ) -> bool:
        pull_request = self._create_patch_pull_request(task, workspace, branch)
        if not pull_request:
            self.logger.error("Unable to open patch pull request for %s", task.name)
            return False
        entry = next(item for item in self._patch_order if item["branch"] == branch)
        entry["status"] = "open"
        entry["pull_request"] = pull_request
        if not self._save_patch_order():
            return False
        self._has_open_patch_pr = True
        if task.patch_precondition and task.patch_precondition.ready:
            return self._complete_published_patch(task, workspace, pull_request)
        return True

    def _create_patch_pull_request(
        self, task: PatchTask, workspace: Workspace, branch: str
    ) -> str:
        title, body = task.accept(
            RemediationTaskVisitor(
                on_package_task=self._get_package_patch_description,
                on_layer_task=self._get_layer_patch_description,
            )
        )

        root = workspace.root if isinstance(workspace, Workspace) else workspace
        if task.patch_precondition:
            body += (
                "\n\nDo not merge until this dependency is merged and the patch "
                f"is validated: {task.patch_precondition.pull_request}"
            )
            return self.pr_backend.create_pull_request(
                root,
                branch,
                self.config.main_branch,
                title,
                body,
                draft=not task.patch_precondition.ready,
            )
        return self.pr_backend.create_pull_request(
            root, branch, self.config.main_branch, title, body
        )

    def _get_package_patch_description(
        self, task: PackageRemediationTask
    ) -> tuple[str, str]:
        identifiers = sorted(task.records)
        title = f"Patch proposal for {task.name}"
        body = self._render_template(
            _PACKAGE_PATCH_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "finding_ids": "\n".join(
                    f"- {identifier}" for identifier in identifiers
                ),
            },
        )
        return title, body

    def _get_layer_patch_description(
        self, task: LayerRemediationTask
    ) -> tuple[str, str]:
        title = f"Layer revision proposal for {task.name}"
        packages = sorted({package.name for package in task.package_tasks})
        body = self._render_template(
            _LAYER_PATCH_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "recipes": "\n".join(f"- {recipe}" for recipe in packages),
            },
        )
        return title, body

    def _complete_published_patch(
        self, task: PatchTask, workspace: Workspace, pull_request: str
    ) -> bool:
        try:
            pr = self.pr_backend.get_pull_request(workspace.root, pull_request)
            if (
                pr.state != "OPEN"
                or pr.source_branch != task.feature_branch
                or pr.target_branch != self.config.main_branch
                or pr.source_revision != task.feature_head
            ):
                raise RuntimeError("Product pull request changed before cleanup")
            self.patch_engine.on_published(task, workspace)
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self.logger.error("Cannot complete published patch: %s", error)
            return False
        return True

    def _render_template(self, template_name: str, values: dict[str, str]) -> str:
        if self.config.templates_dir is not None:
            template_path = self.config.templates_dir / template_name
            if template_path.is_file():
                template = template_path.read_text(encoding="utf-8")
            else:
                template = self._read_bundled_template(template_name)
        else:
            template = self._read_bundled_template(template_name)
        return template.format_map(values).rstrip("\n")

    @staticmethod
    def _read_bundled_template(template_name: str) -> str:
        return TEMPLATES_PATH.joinpath(template_name).read_text(encoding="utf-8")

    def _patch_tasks(self, tasks: list[PatchTask]) -> bool:
        """Patch tasks concurrently and pass results to the staging workflow."""
        scheduler = self.patch_scheduler_factory.get_scheduler(
            request_workspace=self.workspace_manager.get_workspace,
            prepare_task=self._prepare_patch_task,
            request_patch=self._patch_one,
            complete_task=self._integrate_and_publish,
        )
        return scheduler.run(tasks)

    def _recover_reassessment_branch(
        self, branch: str, package: PackageRemediationTask, root: Path
    ) -> bool:
        git = self.workspace_manager.git
        main = f"origin/{self.config.main_branch}"
        reference = f"origin/{branch}"
        base = git.get_merge_base(root, main, reference)
        paths = git.list_changed_files(root, main, reference)
        directory = records_directory(self.config, root)
        if not paths:
            raise ValueError(f"Empty reassessment branch {branch}")
        identifiers = []
        reasons = []
        for path in paths:
            identifier, reason = self._validate_reassessment_record(
                branch, package, root, path, base, directory
            )
            identifiers.append(identifier)
            reasons.append(reason)
        title = f"Updated assessment proposal for {package.name}"
        body = self._get_recovered_reassessment_body(package, identifiers, reasons)
        return self._open_assessment_pull_request(package, root, branch, title, body)

    def _get_recovered_reassessment_body(
        self,
        package: PackageRemediationTask,
        identifiers: list[str],
        reasons: list[str],
    ) -> str:
        return self._render_template(
            _PACKAGE_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": package.name,
                "finding_ids": "\n".join(f"- {item}" for item in sorted(identifiers)),
                "strategy_details": "See the record changes.",
                "review_note": "Renewed assessment review is required:\n"
                + "\n".join(reasons)
                + "\n\n",
            },
        )

    def _validate_reassessment_record(
        self,
        branch: str,
        package: PackageRemediationTask,
        root: Path,
        path: Path,
        base: str,
        directory: Path,
    ) -> tuple[str, str]:
        if (
            path.parent != directory
            or path.suffix.lower() not in REMEDIATION_RECORD_SUFFIXES
        ):
            raise ValueError(f"Unexpected reassessment path: {path}")
        old, new = self._load_reassessment_records(branch, root, path, base)
        if (
            old.recipe != package.name
            or old.layer != package.layer
            or old.vulnerability_id not in package.records
            or (
                old.strategy == new.strategy
                and old.first_fixed_version == new.first_fixed_version
            )
        ):
            raise ValueError(f"Mismatched reassessment record: {path}")
        old.first_fixed_version = new.first_fixed_version
        old.strategy = new.strategy
        old.recommendation_rationale = new.recommendation_rationale
        if old != new:
            raise ValueError(f"Unexpected reassessment changes: {path}")
        return new.vulnerability_id, new.recommendation_rationale

    def _load_reassessment_records(
        self, branch: str, root: Path, path: Path, base: str
    ) -> tuple[RemediationRecord, RemediationRecord]:
        git = self.workspace_manager.git
        old_text = git.read_file_at_ref(root, base, path)
        if (
            git.read_file_at_ref(root, f"origin/{self.config.main_branch}", path)
            != old_text
        ):
            raise ValueError(f"Record changed since reassessment: {path}")
        old = package_record_from_payload(load_record_contents(old_text, path), path)
        new = package_record_from_payload(
            load_record_contents(
                git.read_file_at_ref(root, f"origin/{branch}", path), path
            ),
            path,
        )
        return old, new

    def _get_blocked_package_tasks(
        self, packages: list[PackageRemediationTask]
    ) -> set[tuple[str, str]]:
        root = self.workspace_manager.integration_workspace
        git = self.workspace_manager.git
        open_branches, states = self._get_assessment_review_states(root)
        remote = set(git.list_remote_branches(root, ASSESSMENT_STRATEGY_BRANCH_PREFIX))
        blocked: set[tuple[str, str]] = set()
        by_branch = {
            self.workspace_manager.get_reassessment_branch_name(package): package
            for package in packages
        }
        if len(by_branch) != len(packages):
            raise ValueError("Multiple packages map to the same reassessment branch")
        for branch in sorted(remote | set(states) | (open_branches & set(by_branch))):
            package = by_branch.get(branch)
            if package is None:
                continue
            state = "OPEN" if branch in open_branches else states.get(branch)
            if self._reassessment_is_pending(
                branch, package, state, branch in remote, root
            ):
                blocked.add((package.layer, package.name))

        for branch in sorted(open_branches - set(by_branch)):
            blocked.update(
                self._get_package_tasks_in_assessment(branch, packages, root)
            )
        return blocked & {(package.layer, package.name) for package in packages}

    def _get_assessment_review_states(
        self, root: Path
    ) -> tuple[set[str], dict[str, str]]:
        requests = self.pr_backend.list_open(root, ASSESSMENT_BRANCH_PREFIX)
        history = self.pr_backend.list_all(root, ASSESSMENT_STRATEGY_BRANCH_PREFIX)
        if not isinstance(requests, dict) or not isinstance(history, dict):
            raise TypeError("Invalid assessment pull-request list")
        open_branches = set(requests.values())
        if not all(
            isinstance(branch, str) and branch.startswith(ASSESSMENT_BRANCH_PREFIX)
            for branch in open_branches
        ):
            raise ValueError("Invalid assessment pull-request branch")
        states: dict[str, str] = {}
        for entry in history.values():
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not entry[0].startswith(ASSESSMENT_STRATEGY_BRANCH_PREFIX)
                or entry[1] not in {"OPEN", "CLOSED", "MERGED"}
            ):
                raise ValueError("Invalid assessment pull-request history")
            states.setdefault(entry[0], entry[1])
        return open_branches, states

    def _reassessment_is_pending(
        self,
        branch: str,
        package: PackageRemediationTask,
        state: str | None,
        remote_exists: bool,
        root: Path,
    ) -> bool:
        if not remote_exists:
            return state == "OPEN"
        git = self.workspace_manager.git
        if not git.fetch_ref(root, branch):
            raise RuntimeError(f"Cannot fetch assessment branch {branch}")
        if state == "MERGED":
            main = f"origin/{self.config.main_branch}"
            ref = f"origin/{branch}"
            paths = git.list_changed_files(root, main, ref)
            if all(
                git.read_file_at_ref(root, main, path)
                == git.read_file_at_ref(root, ref, path)
                for path in paths
            ):
                return False
        if state is None:
            try:
                if not self._recover_reassessment_branch(branch, package, root):
                    self.logger.error("Unable to recover reassessment %s", branch)
            except (OSError, RuntimeError, ValueError) as error:
                self.logger.error("Cannot recover reassessment %s: %s", branch, error)
        return True

    def _get_package_tasks_in_assessment(
        self, branch: str, packages: list[PackageRemediationTask], root: Path
    ) -> set[tuple[str, str]]:
        git = self.workspace_manager.git
        if not git.fetch_ref(root, branch):
            raise RuntimeError(f"Cannot fetch assessment branch {branch}")
        reference = f"origin/{branch}"
        directory = records_directory(self.config, root)
        blocked: set[tuple[str, str]] = set()
        for path in git.list_changed_files(
            root, f"origin/{self.config.main_branch}", reference
        ):
            if (
                path.parent != directory
                or path.suffix.lower() not in REMEDIATION_RECORD_SUFFIXES
            ):
                continue
            payload = load_record_contents(
                git.read_file_at_ref(root, reference, path), path
            )
            if isinstance(payload, dict) and "vulnerability_id" in payload:
                record = package_record_from_payload(payload, path)
                blocked.add((record.layer, record.recipe))
            elif isinstance(payload, dict) and "affected_vulnerabilities" in payload:
                record = layer_record_from_payload(payload, path)
                blocked.update(
                    (package.layer, package.name)
                    for package in packages
                    if package.layer == record.layer
                    and set(package.records) & set(record.affected_vulnerabilities)
                )
            else:
                raise ValueError(f"Unrecognized assessment record: {path}")
        return blocked

    def patch(self) -> bool:
        """Patch approved pending records and run build gates.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        if not self.workspace_manager.ensure_clean_state():
            return False
        if not self._load_patch_order() or not self._reconcile_patch_order():
            return False
        if not self.workspace_manager.recreate_staging_branch():
            self.logger.error("Unable to recreate the staging branch")
            return False
        assessed_package_tasks = self.task_factory.create_patch_tasks()
        self._tasks_with_approved_records = assessed_package_tasks
        records_commit = self.workspace_manager.git.head_commit(
            self.workspace_manager.integration_workspace
        )
        try:
            blocked = self._get_blocked_package_tasks(assessed_package_tasks)
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self.logger.error("Unable to inspect assessment reviews: %s", error)
            return False
        log_data(self.logger, "Blocked by pending review", sorted(blocked))
        ordered_tasks = self._select_patch_tasks(
            assessed_package_tasks, blocked, records_commit
        )
        log_data(self.logger, "Patch order", [t.name for t in ordered_tasks])
        return self._patch_tasks(ordered_tasks)

    def _select_patch_tasks(
        self,
        assessed_package_tasks: list[PackageRemediationTask],
        blocked: set[tuple[str, str]],
        records_commit: str,
    ) -> list[PatchTask]:
        layer_tasks = [
            task
            for task in self.task_factory.create_layer_tasks(assessed_package_tasks)
            if not any(layer == task.name for layer, _ in blocked)
        ]
        if layer_tasks:
            self.workspace_manager.enable_layer_synchronization()
        package_tasks = [
            task
            for task in assessed_package_tasks
            if (task.layer, task.name) not in blocked
            if any(
                record.strategy in _PACKAGE_PATCH_STRATEGIES
                for record in task.records.values()
            )
        ]
        for layer, recipe in sorted(blocked):
            self.logger.warning(
                "Skipping %s/%s pending assessment review", layer, recipe
            )

        ordered_tasks = get_ordered_patch_tasks(package_tasks, layer_tasks)
        for task in ordered_tasks:
            task.records_commit = records_commit
        return self._pending_patch_tasks(ordered_tasks)

    def _pending_patch_tasks(self, ordered_tasks: list[PatchTask]) -> list[PatchTask]:
        excluded = {
            entry["branch"]
            for entry in self._patch_order
            if entry.get("status") in {"merged", "skipped"}
        }
        return [
            task
            for task in ordered_tasks
            if self.workspace_manager.get_patch_branch_name(task) not in excluded
            and (
                self.workspace_manager.get_patch_branch_name(task)
                not in self._open_patch_branches
                or self.patch_engine.can_continue(task)
            )
        ]

    def run(self) -> bool:
        """Run assessment followed by patching.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.assess() and self.patch()
