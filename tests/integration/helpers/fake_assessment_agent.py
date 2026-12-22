"""Assessment agent fake."""

from __future__ import annotations

from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks import PackageRemediationTask


class FakeAssessmentAgent:
    """Deterministic ``AssessmentAgent`` marking every finding as affected.

    Attributes:
        strategy: Default strategy proposed for every recipe.
        severity: Default severity.
        strategies: Per-recipe strategy overrides.
        severities: Per-recipe severity overrides.
        failing: Recipes whose assessment fails.
        assessed: Tasks the agent was asked to assess.
    """

    def __init__(
        self,
        strategy: PatcherStrategy = PatcherStrategy.CUSTOM_PATCH,
        severity: str = "HIGH",
    ) -> None:
        """Create an agent proposing ``strategy`` with ``severity``."""
        self.strategy = strategy
        self.severity = severity
        self.strategies: dict[str, str] = {}
        self.severities: dict[str, str] = {}
        self.failing: set[str] = set()
        self.assessed: list[PackageRemediationTask] = []

    def assess(self, task: PackageRemediationTask) -> bool:
        """Fill the task's records unless the recipe is configured to fail."""
        self.assessed.append(task)
        if task.name in self.failing:
            return False
        for record in task.records.values():
            record.assessment_status = "affected"
            record.strategy = self.strategies.get(task.name, self.strategy)
            record.severity = self.severities.get(task.name, self.severity)
            record.first_fixed_version = "9.9"
            record.recommendation_rationale = "Fake assessment"
            record.threat_model_context = "Fake context"
        return True
