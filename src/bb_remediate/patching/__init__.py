from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

from bb_remediate.workspace import Workspace

if TYPE_CHECKING:
    from bb_remediate.tasks import PackageRemediationTask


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
