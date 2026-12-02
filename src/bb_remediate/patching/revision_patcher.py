from bb_remediate import LayerRemediationTask
from bb_remediate.patching.base import PatcherBase
from bb_remediate.workspace import Workspace


class RevisionPatcher(PatcherBase):
    """Selects and applies a layer revision for affected packages."""

    def patch_layer(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Update a layer revision.

        Args:
            task: Layer task with package version requirements.
            workspace: Prepared task workspace for the revision operation.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
