"""Plan and coordinate layer revision strategies."""

from dataclasses import dataclass

from bb_remediate.patching.base import PatcherBase
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    RevisionStrategy,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class RevisionPlan:
    """Represent selected actions and any requirements left uncovered.

    Attributes:
        actions: Selected candidates, without redundant requirement coverage.
        candidates: All candidates evaluated before selection.
        uncovered_requirements: Recipe and finding IDs not covered by the plan.
    """

    actions: tuple[RevisionCandidate, ...]
    candidates: tuple[RevisionCandidate, ...]
    uncovered_requirements: frozenset[tuple[str, str]]


@dataclass
class RevisionPatcher(PatcherBase):
    """Orchestrate revision strategies for one community-layer task.

    The patcher evaluates strategies, selects a whole-task plan, and executes
    its actions. Strategy-specific candidate discovery and mutations belong to
    the injected strategies.

    Attributes:
        strategies: Enabled strategies used for candidate evaluation and
            execution.
    """

    strategies: tuple[RevisionStrategy, ...]

    def patch(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Plan and apply the least-impact remediation for a layer task.

        Args:
            task: Requirements for exactly one community layer.
            workspace: Prepared workspace used to inspect and modify the task.

        Returns:
            ``True`` when the selected plan and its required validations
            succeed, otherwise ``False``.
        """

    def _plan(
        self,
        task: LayerRemediationTask,
        candidates: tuple[RevisionCandidate, ...],
    ) -> RevisionPlan:
        """Select a complete, non-redundant plan for the whole layer task.

        Planning compares candidate coverage and impact before any strategy
        mutates the workspace. A layer update may cover several recipe
        requirements and should prevent redundant recipe-level actions.

        Args:
            task: Requirements for exactly one community layer.
            candidates: Non-mutating results from enabled strategies.

        Returns:
            Selected actions, all considered candidates, and any uncovered
            requirements.
        """

    def _execute(
        self,
        plan: RevisionPlan,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Execute selected candidates through their owning strategies.

        Args:
            plan: Plan selected by ``_plan``.
            task: Requirements for the plan's community layer.
            workspace: Prepared workspace for strategy operations.

        Returns:
            ``True`` if every selected action succeeds; otherwise ``False``.
        """
