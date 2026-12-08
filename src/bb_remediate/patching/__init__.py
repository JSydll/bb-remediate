from typing import Protocol, runtime_checkable

from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


@runtime_checkable
class UpstreamPatcher(Protocol):
    """Protocol for applying existing upstream patches."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Find and apply suitable patches.

        Args:
            task: Package task to patch.
            workspace: Prepared workspace context for external commands.
        """
        ...
