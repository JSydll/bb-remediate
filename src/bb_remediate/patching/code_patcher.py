from bb_remediate import PackageRemediationTask
from bb_remediate.patching.base import PatcherBase
from bb_remediate.workspace.bitbake_devtool import BitbakeDevtool


class CodePatcher(PatcherBase):
    """Generates custom patches for findings without upstream fixes.

    Args:
        devtool: Adapter for recipe source and metadata changes.
    """

    def __init__(self, devtool: BitbakeDevtool) -> None:
        pass

    def patch(self, task: PackageRemediationTask) -> bool:
        """Generate and apply package patches.

        Args:
            task: Package task to patch.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
