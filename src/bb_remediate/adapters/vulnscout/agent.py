"""VulnScout-backed package assessment."""

from __future__ import annotations

from bb_remediate.adapters.vulnscout.assessment_report import (
    apply_assessment_report,
)
from bb_remediate.adapters.vulnscout.worker_pool import VulnScoutWorkerPool
from bb_remediate.assessment import AssessmentAgent
from bb_remediate.diagnostics import traced
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


@traced
class VulnScoutAgent(AssessmentAgent):
    """Assess package findings through a bounded pool of VulnScout workers.

    Args:
        config: Workflow and AI-provider configuration.

    The pool size follows ``config.max_workers``. Each worker has a stable
    ID and private cache, and each package task borrows one worker for the
    duration of its assessment.
    """

    def __init__(
        self,
        config: WorkflowConfig,
    ) -> None:
        """Create an agent that uses the configured VulnScout workers.

        Args:
            config: Workflow and AI-provider configuration.
        """
        self.config = config
        self.worker_factory = VulnScoutWorkerPool(config)

    def assess(self, task: PackageRemediationTask) -> bool:
        """Assess one package and record each finding's assessment status.

        Each record is retained and receives the status reported by VulnScout,
        a strategy selected from the fixed-version evidence and enabled
        strategy priority, and available rationale and impact context.

        Args:
            task: Package and vulnerability findings to assess.

        Returns:
            ``True`` when the assessment completes, including when no findings
            remain actionable.

        Raises:
            RuntimeError: If the worker cannot complete the assessment.
            TypeError: If the worker returns malformed assessment data.
            ValueError: If the report omits a requested finding or contains an
                unsupported assessment status.
        """
        if not task.records:
            return True

        with self.worker_factory.acquire() as worker:
            result = worker.run_assessment(self._assessment_arguments(task))
        apply_assessment_report(task, result, self.config)
        return True

    @staticmethod
    def _assessment_arguments(task: PackageRemediationTask) -> list[str]:
        arguments = ["--ai-assess"]
        for record in task.records.values():
            arguments.extend(["--cve", record.vulnerability_id])
        arguments.append("--json")
        return arguments
