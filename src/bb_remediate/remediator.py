import json
import logging

from bb_remediate import PATCH_BRANCH_PREFIX, TEMPLATES_PATH
from bb_remediate.adapters.bitbake import Bitbake
from bb_remediate.adapters.pullrequest_backend import PullRequestBackend
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import (
    PatchSchedulerFactory,
    PatchTask,
)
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
_PACKAGE_PATCH_STRATEGIES = {"upstream_patch_backport", "custom_patch"}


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

        if not self.workspace_manager.cleanup_completed_branches():
            self.logger.error("Unable to clean completed workflow branches")

    def _publish_package_assessment(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
        *,
        strategy_review: bool = False,
    ) -> bool:
        if not task.records:
            return True

        branch = (
            self.workspace_manager.create_strategy_review_branch(task, workspace)
            if strategy_review
            else self.workspace_manager.create_assessment_branch(task, workspace)
        )
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        paths = self.assessment_engine.persist_package_records(task, root)
        if paths is None:
            return False
        verb = "Update" if strategy_review else "Add"
        record_description = (
            "strategy proposals" if strategy_review else "assessment records"
        )
        if not self.workspace_manager.commit_paths(
            root,
            paths,
            f"{verb} {record_description} for {task.name}",
        ):
            self.logger.error(
                "Unable to commit assessment records for %s",
                task.name,
            )
            return False

        if not self.workspace_manager.publish_branch(task, workspace, branch):
            return False
        vulnerability_ids = sorted(task.records)
        title_prefix = (
            "Updated strategy proposal" if strategy_review else "Assessment proposal"
        )
        title = f"{title_prefix} for {task.name}"
        strategy_details = "\n".join(
            f"- {identifier}: {record.strategy}"
            for identifier, record in sorted(task.records.items())
        )
        review_note = ""
        if strategy_review and task.strategy_review_reason:
            review_note = (
                "A previously approved strategy was infeasible: "
                f"{task.strategy_review_reason}\n\n"
            )
        body = self._render_template(
            _PACKAGE_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "finding_ids": "\n".join(
                    f"- {identifier}" for identifier in vulnerability_ids
                ),
                "strategy_details": strategy_details,
                "review_note": review_note,
            },
        )
        if not self.pr_backend.create_pull_request(
            root,
            branch,
            self.config.main_branch,
            title,
            body,
        ):
            self.logger.error(
                "Unable to open assessment pull request for %s",
                task.name,
            )
            return False
        return True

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
        body = self._render_template(
            _LAYER_ASSESSMENT_PR_BODY_TEMPLATE,
            {
                "task_name": task.name,
                "current_revision": record.current_revision,
                "recommended_revision": record.recommended_revision,
                "rationale": record.rationale,
                "side_effects": record.side_effects,
                "finding_ids": ", ".join(sorted(record.affected_vulnerabilities)),
            },
        )
        if not self.pr_backend.create_pull_request(
            root,
            branch,
            self.config.main_branch,
            title,
            body,
        ):
            self.logger.error(
                "Unable to open layer assessment pull request for %s",
                task.name,
            )
            return False
        return True

    def assess(self) -> bool:
        """Assess findings and prepare review branches.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        if not self.workspace_manager.ensure_clean_state():
            return False

        tasks = self.task_factory.create_assessment_tasks()
        if not tasks:
            return True

        if not self.assessment_engine.assess_packages(tasks):
            self.logger.error("One or more package assessments failed")
            return False

        layer_tasks = self.task_factory.create_layer_tasks(tasks)
        if layer_tasks and not self.assessment_engine.assess_layers(layer_tasks):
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
        visitor = RemediationTaskVisitor(
            on_package_task=lambda t: self.workspace_manager.create_patch_branch(
                t, workspace
            ),
            on_layer_task=lambda t: self.workspace_manager.create_layer_patch_branch(
                t, workspace
            ),
        )
        task.feature_branch = task.accept(visitor)
        if task.is_resumable and not self.workspace_manager.rebase_patch_branch(
            task, workspace
        ):
            self.logger.error("Unable to rebase pending patch branch for %s", task.name)
            return False
        return True

    def _patch_one(self, task: PatchTask, workspace: Workspace) -> bool:
        succeeded = task.is_resumable or task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda package_task: self.patch_engine.patch_package(
                    package_task,
                    workspace,
                ),
                on_layer_task=lambda layer_task: self.patch_engine.patch_layer(
                    layer_task,
                    workspace,
                ),
            )
        )
        if succeeded:
            if not self.workspace_manager.publish_branch(task, workspace):
                return False
            root = workspace.root if isinstance(workspace, Workspace) else workspace
            task.feature_head = self.workspace_manager.git.head_commit(root)
            return bool(task.feature_head)
        task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda package_task: (
                    self._publish_package_assessment(
                        package_task,
                        workspace,
                        strategy_review=True,
                    )
                    if package_task.strategy_review_needed
                    else None
                ),
                on_layer_task=lambda layer_task: self._publish_strategy_reviews(
                    layer_task.package_tasks,
                    workspace,
                ),
            )
        )
        return False

    def _publish_strategy_reviews(
        self,
        package_tasks: list[PackageRemediationTask],
        workspace: Workspace,
    ) -> None:
        for task in package_tasks:
            if task.strategy_review_needed and not self._publish_package_assessment(
                task,
                workspace,
                strategy_review=True,
            ):
                return

    def _save_patch_order(self) -> bool:
        path = self.config.state_dir / _PATCH_ORDER_FILE
        temporary_path = path.with_suffix(".json.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary_path.write_text(
                json.dumps(self._patch_order, indent=2) + "\n",
                encoding="utf-8",
            )
            temporary_path.replace(path)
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
        if not self._record_patch_order(task, branch):
            return False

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
        if not git.fetch_branch(root, branch):
            self.logger.error("Unable to verify published patch branch %s", branch)
            return False
        if git.head_commit_at_ref(root, f"origin/{branch}") != task.feature_head:
            self.logger.error("Patch branch %s changed after its staging build", branch)
            return False
        if self._has_open_patch_pr:
            self.logger.info("Patch branch %s is pending another patch PR", branch)
            return True

        def package_description(task: PackageRemediationTask) -> tuple[str, str]:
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

        def layer_description(task: LayerRemediationTask) -> tuple[str, str]:
            title = f"Layer revision proposal for {task.name}"
            packages = sorted(package.recipe for package in task.packages)
            body = self._render_template(
                _LAYER_PATCH_PR_BODY_TEMPLATE,
                {
                    "task_name": task.name,
                    "recipes": "\n".join(f"- {recipe}" for recipe in packages),
                },
            )
            return title, body

        title, body = task.accept(
            RemediationTaskVisitor(
                on_package_task=package_description,
                on_layer_task=layer_description,
            )
        )

        pull_request = self.pr_backend.create_pull_request(
            workspace.root if isinstance(workspace, Workspace) else workspace,
            branch,
            self.config.main_branch,
            title,
            body,
        )
        if not pull_request:
            self.logger.error("Unable to open patch pull request for %s", task.name)
            return False
        entry = next(item for item in self._patch_order if item["branch"] == branch)
        entry["status"] = "open"
        entry["pull_request"] = pull_request
        if not self._save_patch_order():
            return False
        self._has_open_patch_pr = True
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
        layer_tasks = [
            task
            for task in self.task_factory.create_layer_tasks(assessed_package_tasks)
        ]
        package_tasks = [
            task
            for task in assessed_package_tasks
            if any(
                record.strategy in _PACKAGE_PATCH_STRATEGIES
                for record in task.records.values()
            )
        ]

        ordered_tasks = get_ordered_patch_tasks(package_tasks, layer_tasks)
        excluded = {
            entry["branch"]
            for entry in self._patch_order
            if entry.get("status") in {"open", "merged", "skipped"}
        }
        ordered_tasks = [
            task
            for task in ordered_tasks
            if self.workspace_manager.get_patch_branch_name(task)
            not in excluded | self._open_patch_branches
        ]
        return self._patch_tasks(ordered_tasks)

    def run(self) -> bool:
        """Run assessment followed by patching.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.assess() and self.patch()
