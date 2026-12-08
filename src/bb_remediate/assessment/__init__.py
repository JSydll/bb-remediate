from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from bb_remediate.tasks import PackageRemediationTask


@runtime_checkable
class AssessmentAgent(Protocol):
    """Protocol for assessing package vulnerability findings.

    Implementations add remediation records to the supplied task. An
    ``AssessmentEngine`` may invoke an agent concurrently for separate package
    tasks, according to its configured subprocess limit.
    """

    def assess(self, task: PackageRemediationTask) -> bool:
        """Assess a package task.

        Args:
            task: Package and vulnerability findings.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        ...
