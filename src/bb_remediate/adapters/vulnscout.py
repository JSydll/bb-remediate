from bb_remediate import PackageRemediationTask
from bb_remediate.assessment import AssessmentAgent


class VulnScoutAgent(AssessmentAgent):
    """Adapts VulnScout to the package assessment protocol."""

    def assess(self, task: PackageRemediationTask) -> bool:
        """Assess findings and add remediation proposals.

        Args:
            task: Package task to assess.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
