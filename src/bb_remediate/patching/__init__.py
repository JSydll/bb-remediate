from typing import Protocol, runtime_checkable

from bb_remediate import PackageRemediationTask


@runtime_checkable
class UpstreamPatcher(Protocol):
    """Protocol for applying existing upstream patches."""

    def patch(self, task: PackageRemediationTask) -> None:
        """Find and apply suitable patches.

        Args:
            task: Package task to patch.
        """
