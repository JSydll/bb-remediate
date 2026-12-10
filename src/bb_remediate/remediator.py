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
        self._open_patch_pr = False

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
            self.workspace_manager.create_reassessment_branch(task, workspace)
            if strategy_review and task.fixed_version_review_originals
            else self.workspace_manager.create_strategy_review_branch(task, workspace)
            if strategy_review
            else self.workspace_manager.create_assessment_branch(task, workspace)
        )
        root = workspace.root if isinstance(workspace, Workspace) else workspace
        paths = (
            self.assessment_engine.persist_reassessment_records(task, root)
            if strategy_review and task.fixed_version_review_originals
            else self.assessment_engine.persist_package_records(task, root)
        )
        if paths is None:
            self.logger.error("Unable to persist review records for %s", task.name)
            return False
        verb = "Update" if strategy_review else "Add"
        record_description = (
            "assessment proposals" if task.fixed_version_review_originals
            else "strategy proposals" if strategy_review else "assessment records"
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

        published = (
            self.workspace_manager.publish_new_review_branch(workspace, branch)
            if strategy_review and task.fixed_version_review_originals
            else self.workspace_manager.publish_branch(task, workspace, branch)
        )
        if not published:
            self.logger.error("Unable to publish assessment branch for %s", task.name)
            return False
        vulnerability_ids = sorted(task.records)
        title_prefix = (
            "Updated assessment proposal" if task.fixed_version_review_originals
            else "Updated strategy proposal" if strategy_review else "Assessment proposal"
        )
        title = f"{title_prefix} for {task.name}"
        strategy_details = "\n".join(
            f"- {identifier}: {record.strategy}"
            for identifier, record in sorted(task.records.items())
        )
        review_note = ""
        if strategy_review and task.strategy_review_reason:
            review_note = (
                "Renewed assessment review is required: "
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
        if task.resume_existing_branch and not self.workspace_manager.rebase_patch_branch(
            task, workspace
        ):
            self.logger.error("Unable to rebase pending patch branch for %s", task.name)
            return False
        return True

    def _patch_one(self, task: PatchTask, workspace: Workspace) -> bool:
        if task.resume_existing_branch:
            return True
        succeeded = task.accept(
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
            return self.workspace_manager.publish_branch(task, workspace)
        needs_review = task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda package: package.strategy_review_needed,
                on_layer_task=lambda layer: any(
                    package.strategy_review_needed for package in layer.package_tasks
                ),
            )
        )
        if not needs_review:
            return False
        try:
            with self.workspace_manager.review_workspace(workspace) as review_workspace:
                published = task.accept(
                    RemediationTaskVisitor(
                        on_package_task=lambda package_task: (
                            self._publish_package_assessment(
                                package_task, review_workspace, strategy_review=True
                            )
                            if package_task.strategy_review_needed
                            else True
                        ),
                        on_layer_task=lambda layer_task: self._publish_strategy_reviews(
                            layer_task.package_tasks, review_workspace
                        ),
                    )
                )
                if not published:
                    self.logger.error("Unable to publish reassessment for %s", task.name)
        except RuntimeError as error:
            self.logger.error("Unable to publish reassessment: %s", error)
        return False

    def _publish_strategy_reviews(
        self,
        package_tasks: list[PackageRemediationTask],
        workspace: Workspace,
    ) -> bool:
        for task in package_tasks:
            if task.strategy_review_needed and not self._publish_package_assessment(
                task,
                workspace,
                strategy_review=True,
            ):
                self.logger.error("Unable to publish reassessment for %s", task.name)
                return False
        return True

    def _load_patch_order(self) -> bool:
        path = self.config.state_dir / "patch-order.json"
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
        for entry in loaded:
            if entry.get("status") not in {"pending", "open", "merged", "skipped"}:
                self.logger.warning(
                    "Skipping legacy patch state for manual resolution: %s",
                    entry.get("branch"),
                )
                entry["status"] = "skipped"
        self._patch_order = loaded
        return True

    def _save_patch_order(self) -> bool:
        path = self.config.state_dir / "patch-order.json"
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

    def _record_patch_order(
        self,
        task: PatchTask,
        branch: str,
        *,
        feature_head: str = "",
        staging_head: str = "",
    ) -> bool:
        existing = next(
            (entry for entry in self._patch_order if entry.get("branch") == branch),
            None,
        )
        if existing is not None:
            previous = existing.copy()
            existing.update(
                status="pending",
                feature_head=feature_head or str(existing.get("feature_head", "")),
                staging_head=staging_head or str(existing.get("staging_head", "")),
            )
            if self._save_patch_order():
                return True
            existing.clear()
            existing.update(previous)
            return False
        entry: dict[str, str | int] = {
            "sequence": len(self._patch_order) + 1,
            "task": task.name,
            "branch": branch,
            "status": "pending",
            "feature_head": feature_head,
            "staging_head": staging_head,
        }
        self._patch_order.append(entry)
        if self._save_patch_order():
            return True
        self._patch_order.pop()
        return False

    def _record_open_pull_request(self, branch: str, pull_request: str) -> bool:
        entry = next(
            (item for item in self._patch_order if item.get("branch") == branch),
            None,
        )
        if entry is None:
            return False
        entry["status"] = "open"
        entry["pull_request"] = pull_request
        if self._save_patch_order():
            return True
        entry["status"] = "pending"
        entry.pop("pull_request", None)
        return False

    def _reconcile_patch_order(self) -> bool:
        workspace = self.workspace_manager.integration_workspace
        open_pull_requests = self.pr_backend.list_open(workspace, PATCH_BRANCH_PREFIX)
        if not isinstance(open_pull_requests, dict):
            open_pull_requests = {}
        open_by_branch = {
            branch: pull_request
            for pull_request, branch in open_pull_requests.items()
            if isinstance(pull_request, str) and isinstance(branch, str)
        }
        self._open_patch_pr = bool(open_by_branch)
        changed = False
        for entry in self._patch_order:
            branch = str(entry["branch"])
            if branch in open_by_branch:
                entry["status"] = "open"
                entry["pull_request"] = open_by_branch[branch]
                changed = True
            elif entry.get("status") == "open":
                pull_request = entry.get("pull_request")
                if isinstance(pull_request, str) and self.pr_backend.is_merged(
                    workspace, pull_request
                ):
                    entry["status"] = "merged"
                else:
                    entry["status"] = "skipped"
                changed = True
        return not changed or self._save_patch_order()

    def _stored_patch_status(self, branch: str) -> str | None:
        for entry in self._patch_order:
            if entry.get("branch") == branch:
                status = entry.get("status")
                return status if isinstance(status, str) else None
        return None

    def _integrate_and_publish(
        self,
        task: PatchTask,
        workspace: Workspace,
    ) -> bool:
        branch = task.feature_branch
        if branch is None:
            self.logger.error("No patch feature branch prepared for %s", task.name)
            return False

        if not self.workspace_manager.publish_branch(task, workspace):
            return False
        git = self.workspace_manager.git
        source_root = workspace.root if isinstance(workspace, Workspace) else workspace
        try:
            feature_head = git.head_commit(source_root)
        except RuntimeError:
            return False
        if not isinstance(feature_head, str) or not feature_head:
            self.logger.error("Unable to determine feature head for %s", branch)
            return False
        if not self._record_patch_order(task, branch, feature_head=feature_head):
            return False

        collected = task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda t: self.workspace_manager.collect_on_staging(
                    t, workspace, feature_head=feature_head
                ),
                on_layer_task=lambda t: self.workspace_manager.collect_layer_on_staging(
                    t, workspace, feature_head=feature_head
                ),
            )
        )
        if not collected:
            self.logger.error("Unable to collect %s on staging", task.name)
            return False
        staging_head = git.head_commit(self.workspace_manager.integration_workspace)
        if not isinstance(staging_head, str):
            staging_head = ""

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
        try:
            fetched = git.fetch_branch(source_root, branch)
            published_head = (
                git.head_commit_at_ref(source_root, f"origin/{branch}")
                if fetched else ""
            )
        except RuntimeError:
            published_head = ""
        if not isinstance(published_head, str) or published_head != feature_head:
            self.logger.error(
                "Patch branch %s changed after its staging build",
                branch,
            )
            return False
        if not self._record_patch_order(
            task,
            branch,
            feature_head=feature_head,
            staging_head=staging_head,
        ):
            return False

        if self._open_patch_pr:
            self.logger.info(
                "Patch branch %s is ready; another patch pull request is pending",
                branch,
            )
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
        if not self._record_open_pull_request(branch, pull_request):
            return False
        self._open_patch_pr = True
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
            max_workers=self.config.max_workers,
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
        pending_tasks = []
        for task in ordered_tasks:
            branch = self.workspace_manager.patch_branch_name(task)
            status = self._stored_patch_status(branch)
            if status in {"open", "merged", "skipped"}:
                continue
            pending_tasks.append(task)
        ordered_tasks = pending_tasks
        self._open_patch_pr = self._open_patch_pr or any(
            entry.get("status") == "open" for entry in self._patch_order
        )
        return self._patch_tasks(ordered_tasks)

    def run(self) -> bool:
        """Run assessment followed by patching.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.assess() and self.patch()
