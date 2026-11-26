from bb_remediate import LayerRemediationTask, PackageRemediationTask
from bb_remediate.patching import UpstreamPatcher
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.workflow_config import WorkflowConfig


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
        pass

    def patch_package(self, task: PackageRemediationTask) -> bool:
        """Patch and verify a package task.

        Args:
            task: Package task to patch.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def patch_layer(self, task: LayerRemediationTask) -> bool:
        """Apply a layer revision strategy.

        Args:
            task: Layer task to patch.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
