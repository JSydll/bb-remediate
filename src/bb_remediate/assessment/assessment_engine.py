"""Coordinate package and layer assessment."""

from concurrent.futures import ThreadPoolExecutor

from bb_remediate import (
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.assessment import AssessmentAgent
from bb_remediate.workflow_config import WorkflowConfig


class AssessmentEngine:
    """Coordinates product-context assessment.

    Args:
        assessment_agent: Agent for package findings.
        config: Product context and concurrency settings.

    Proposals are added to the supplied tasks.
    """

    def __init__(
        self, assessment_agent: AssessmentAgent, config: WorkflowConfig
    ) -> None:
        """Create an assessment coordinator.

        Args:
            assessment_agent: Agent for package findings.
            config: Product context and concurrency settings.

        Raises:
            ValueError: If ``max_workers`` is not positive.
        """
        if config.max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        self.assessment_agent = assessment_agent
        self.config = config

    def assess_packages(self, tasks: list[PackageRemediationTask]) -> bool:
        """Assess package findings.

        Args:
            tasks: Package tasks to assess independently. Calls may run
                concurrently up to ``config.max_workers``. Findings whose
                ``assessment_status`` is already set are treated as complete
                and are not submitted to the agent.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        if not tasks:
            return True

        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            results = list(executor.map(self._assess_pending_records, tasks))
        return all(results)

    def _assess_pending_records(
        self, task: PackageRemediationTask
    ) -> bool:
        """Assess only findings that do not already have a durable status.

        Args:
            task: Package work unit to update.

        Returns:
            ``True`` if no assessment is needed or the agent succeeds.
        """
        pending_records = {
            key: record
            for key, record in task.records.items()
            if record.assessment_status is None
        }
        if not pending_records:
            return True

        pending_task = PackageRemediationTask(
            recipe=task.recipe,
            layer=task.layer,
            current_version=task.current_version,
            records=pending_records,
        )
        succeeded = self.assessment_agent.assess(pending_task)
        task.records.update(pending_task.records)
        return succeeded

    def assess_layers(self, tasks: list[LayerRemediationTask]) -> bool:
        """Assess shared layer revision updates.

        Args:
            tasks: Layer tasks to assess.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
