from bb_remediate import LayerRemediationTask, PackageRemediationTask
from bb_remediate.assessment import AssessmentAgent
from bb_remediate.workflow_config import WorkflowConfig


class AssessmentEngine:
    """Coordinates product-context assessment.

    Args:
        assessment_agent: Agent for package findings.
        config: Product context and threat-model settings.

    Proposals are added to the supplied tasks.
    """

    def __init__(
        self, assessment_agent: AssessmentAgent, config: WorkflowConfig
    ) -> None:
        pass

    def assess_packages(self, tasks: list[PackageRemediationTask]) -> bool:
        """Assess package findings.

        Args:
            tasks: Package tasks to assess.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def assess_layers(self, tasks: list[LayerRemediationTask]) -> bool:
        """Assess shared layer revision updates.

        Args:
            tasks: Layer tasks to assess.

        Returns:
            ``True`` on success, otherwise ``False``.
        """