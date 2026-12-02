"""
Patch engine for handling different patching strategies.

Dispatches package remediation records to upstream-fix or custom-code
patchers, rejects unsupported strategies, and routes layer tasks to the
revision patcher.
"""

import logging

from bb_remediate import LayerRemediationTask, PackageRemediationTask
from bb_remediate.patching import UpstreamPatcher
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.workflow_config import WorkflowConfig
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
        if not task.records:
            self.logger.error("Package task %s has no remediation records", task.name)
            return False

        supported_strategies = {"upstream", "code"}
        unsupported = {
            record.strategy
            for record in task.records.values()
            if record.strategy not in supported_strategies
        }
        if unsupported:
            self.logger.error(
                "Unsupported patch strategies for %s: %s",
                task.name,
                ", ".join(sorted(unsupported)),
            )
            return False

        for strategy in ("upstream", "code"):
            records = {
                key: record
                for key, record in task.records.items()
                if record.strategy == strategy
            }
            if not records:
                continue

            task_strategy_filtered = PackageRemediationTask(
                name=task.name,
                layer=task.layer,
                current_version=task.current_version,
                records=records,
                feature_branch=task.feature_branch,
            )
            
            patcher = (
                self.upstream_patcher if strategy == "upstream" else self.code_patcher
            )
            if not patcher.patch(task_strategy_filtered, workspace):
                self.logger.error(
                    "%s patching failed for %s",
                    strategy,
                    task.name,
                )
                return False
            
        return True

    def patch_layer(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Apply a layer revision strategy.

        Args:
            task: Layer task to patch.
            workspace: Prepared task workspace for the patch operation.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.revision_patcher.patch_layer(task, workspace)
