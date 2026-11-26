from bb_remediate import LayerRemediationTask
from bb_remediate.patching.base import PatcherBase


class RevisionPatcher(PatcherBase):
    """Selects and applies a layer revision for affected packages."""

    def patch_layer(self, task: LayerRemediationTask) -> bool:
        """Update a layer revision.

        Args:
            task: Layer task with package version requirements.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
