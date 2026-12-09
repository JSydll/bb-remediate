"""
Patch engine for handling different patching strategies.

Dispatches package remediation records to upstream-fix or custom-code
patchers, rejects unsupported strategies, and routes layer tasks to the
revision patcher.
"""

import logging

from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching import UpstreamPatcher
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig, patch_strategy_names
from bb_remediate.workspace import Workspace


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
    ) -> bool:
        """Patch and verify a package task.

        Args:
            task: Package task to patch.
            workspace: Prepared task workspace for the patch operation.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        if not self._has_records(task):
            return False
        if not self._validate_package_strategies(task):
            return False
        return self._patch_configured_strategies(task, workspace)

    def _has_records(self, task: PackageRemediationTask) -> bool:
        if task.records:
            return True
        self.logger.error("Package task %s has no remediation records", task.name)
        return False

    def _validate_package_strategies(self, task: PackageRemediationTask) -> bool:
        unsupported = self._unsupported_strategies(task)
        if unsupported:
            self.logger.error(
                "Unsupported patch strategies for %s: %s",
                task.name,
                ", ".join(sorted(unsupported)),
            )
            return False

        disabled = self._disabled_strategies(task)
        if disabled:
            self.logger.error(
                "Disabled patch strategies for %s: %s",
                task.name,
                ", ".join(sorted(disabled)),
            )
            return False
        return True

    @staticmethod
    def _unsupported_strategies(task: PackageRemediationTask) -> set[str]:
        supported = set(patch_strategy_names())
        return {
            record.strategy
            for record in task.records.values()
            if record.strategy not in supported
        }

    def _disabled_strategies(self, task: PackageRemediationTask) -> set[str]:
        package_strategies = {"upstream_patch_backport", "custom_patch"}
        return {
            record.strategy
            for record in task.records.values()
            if record.strategy in package_strategies
            if not self.config.patcher_config.is_enabled(record.strategy, task.layer)
        }

    def _patch_configured_strategies(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
    ) -> bool:
        for strategy_name in ("upstream_patch_backport", "custom_patch"):
            if not self._patch_strategy(task, workspace, strategy_name):
                return False
        return True

    def _patch_strategy(
        self,
        task: PackageRemediationTask,
        workspace: Workspace,
        strategy_name: str,
    ) -> bool:
        records = self._records_for_strategy(task, strategy_name)
        if not records:
            return True
        filtered_task = self._strategy_task(task, records)
        patcher = self._patcher_for(strategy_name)
        if patcher.patch(filtered_task, workspace):
            return True
        self.logger.error("%s patching failed for %s", strategy_name, task.name)
        return False

    @staticmethod
    def _records_for_strategy(
        task: PackageRemediationTask,
        strategy_name: str,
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

    def _patcher_for(self, strategy_name: str) -> UpstreamPatcher | CodePatcher:
        return (
            self.upstream_patcher
            if strategy_name == "upstream_patch_backport"
            else self.code_patcher
        )

    def patch_layer(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Apply a layer and package version strategy.

        Args:
            task: Layer task to patch.
            workspace: Prepared task workspace for the patch operation.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.revision_patcher.patch(task, workspace)
