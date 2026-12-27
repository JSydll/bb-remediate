"""
Patch engine for handling different patching strategies.

Dispatches package remediation records to upstream-fix or custom-code
patchers, rejects unassigned strategies, and routes layer tasks to the
revision patcher.
"""

import logging

from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.diagnostics import traced
from bb_remediate.patching import PatchResult, RemediationRecordChange, UpstreamPatcher
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.patcher_config import PatcherStrategy, get_next_strategy
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


@traced
class PatchEngine:
    """Dispatches package and layer tasks to patch strategies.

    Args:
        revision_patcher: Patcher for layer revision changes.
        upstream_patcher: Patcher for existing upstream fixes.
        code_patcher: Patcher for custom fixes.
        config: Workflow settings.
    """

    def __init__(
        self,
        revision_patcher: RevisionPatcher,
        upstream_patcher: UpstreamPatcher,
        code_patcher: CodePatcher,
        config: WorkflowConfig,
    ) -> None:
        self.revision_patcher = revision_patcher
        self.upstream_patcher = upstream_patcher
        self.code_patcher = code_patcher
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def patch_package(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
    ) -> PatchResult:
        """Patch and verify a package task.

        Args:
            task: Package task to patch.
            workspace: Prepared task workspace for the patch operation.

        Returns:
            Patch success or record changes requiring renewed review.
        """
        if not self._has_records(task):
            return PatchResult(False)
        validation = self._validate_package_strategies(task)
        if not validation:
            return validation
        return self._execute_configured_patch_strategies(task, workspace)

    def _has_records(self, task: PackageRemediationTask) -> bool:
        if task.records:
            return True
        self.logger.error("Package task %s has no remediation records", task.name)
        return False

    def _validate_package_strategies(self, task: PackageRemediationTask) -> PatchResult:
        if any(record.strategy is None for record in task.records.values()):
            self.logger.error(
                "Package task %s contains a record without a patch strategy",
                task.name,
            )
            return PatchResult(False)

        disabled = self._disabled_strategies(task)
        if disabled:
            self.logger.error(
                "Disabled patch strategies for %s: %s",
                task.name,
                ", ".join(sorted(disabled)),
            )
            changes = tuple(
                change
                for strategy in sorted(disabled)
                for change in self._propose_next_strategy(
                    task, self._records_for_strategy(task, strategy), strategy
                )
            )
            return PatchResult(False, changes)
        return PatchResult(True)

    def _disabled_strategies(
        self, task: PackageRemediationTask
    ) -> set[PatcherStrategy]:
        package_strategies = {
            PatcherStrategy.UPSTREAM_PATCH_BACKPORT,
            PatcherStrategy.CUSTOM_PATCH,
        }
        return {
            record.strategy
            for record in task.records.values()
            if record.strategy is not None
            if record.strategy in package_strategies
            if not self.config.patcher_config.is_enabled(record.strategy, task.layer)
        }

    def _execute_configured_patch_strategies(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
    ) -> PatchResult:
        for strategy_name in (
            PatcherStrategy.UPSTREAM_PATCH_BACKPORT,
            PatcherStrategy.CUSTOM_PATCH,
        ):
            result = self._execute_patch_strategy(task, workspace, strategy_name)
            if not result:
                return result
        return PatchResult(True)

    def _execute_patch_strategy(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
        strategy_name: PatcherStrategy,
    ) -> PatchResult:
        records = self._records_for_strategy(task, strategy_name)
        if not records:
            return PatchResult(True)
        filtered_task = self._strategy_task(task, records)
        patcher = self._patcher_for(strategy_name)
        if patcher.patch(filtered_task, workspace):
            return PatchResult(True)
        self.logger.error("%s patching failed for %s", strategy_name, task.name)
        return PatchResult(
            False, self._propose_next_strategy(task, records, strategy_name)
        )

    def _propose_next_strategy(
        self,
        task: PackageRemediationTask,
        records: dict[str, RemediationRecord],
        strategy_name: PatcherStrategy,
    ) -> tuple[RemediationRecordChange, ...]:
        next_strategy = get_next_strategy(
            strategy_name, task.layer, self.config.patcher_config
        )
        if next_strategy is None:
            return ()
        reason = f"{strategy_name} failed; {next_strategy} requires review."
        return tuple(
            RemediationRecordChange(
                record.source_path,
                record.recipe,
                record.layer,
                record.vulnerability_id,
                reason,
                strategy=next_strategy,
            )
            for record in records.values()
        )

    @staticmethod
    def _records_for_strategy(
        task: PackageRemediationTask,
        strategy_name: PatcherStrategy,
    ) -> dict[str, RemediationRecord]:
        return {
            key: record
            for key, record in task.records.items()
            if record.strategy == strategy_name
        }

    @staticmethod
    def _strategy_task(
        task: PackageRemediationTask,
        records: dict[str, RemediationRecord],
    ) -> PackageRemediationTask:
        return PackageRemediationTask(
            name=task.name,
            layer=task.layer,
            current_version=task.current_version,
            records=records,
            feature_branch=task.feature_branch,
        )

    def _patcher_for(
        self, strategy_name: PatcherStrategy
    ) -> UpstreamPatcher | CodePatcher:
        return (
            self.upstream_patcher
            if strategy_name == PatcherStrategy.UPSTREAM_PATCH_BACKPORT
            else self.code_patcher
        )

    def patch_layer(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> PatchResult:
        """Apply a layer and package version strategy.

        Args:
            task: Layer task to patch.
            workspace: Prepared task workspace for the patch operation.

        Returns:
            Patch success or record changes requiring renewed review.
        """
        return self.revision_patcher.patch(task, workspace)

    def can_continue(self, task: PackageRemediationTask | LayerRemediationTask) -> bool:
        """Return whether a task has a continuation lifecycle.

        Args:
            task: Remediation task to inspect.

        Returns:
            Whether the task may need continuation.
        """
        return isinstance(
            task, LayerRemediationTask
        ) and self.revision_patcher.can_continue(task)

    def has_pending_work(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> bool:
        """Check for remotely published work before recovering a local branch.

        Args:
            task: Layer task with its intended feature branch.
            workspace: Workspace containing the task.

        Returns:
            Whether published work can be recovered.

        Raises:
            RuntimeError: If the work cannot be reconciled safely.
        """
        return self.revision_patcher.has_pending_work(task, workspace)

    def on_published(
        self, task: PackageRemediationTask | LayerRemediationTask, workspace: Workspace
    ) -> None:
        """Complete task-specific work after the product PR is published.

        Args:
            task: Remediation task whose product PR was published.
            workspace: Workspace containing the task.

        Raises:
            RuntimeError: If completion cannot be verified safely.
        """
        if isinstance(task, LayerRemediationTask):
            self.revision_patcher.on_published(task, workspace)
