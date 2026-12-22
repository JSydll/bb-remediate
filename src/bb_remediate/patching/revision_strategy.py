"""Strategy interfaces and candidate models for layer remediation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, TypeAlias

from bb_remediate.patching import RemediationRecordChange
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace

if TYPE_CHECKING:
    from bb_remediate.patching.layer_revision_update_strategy import (
        LayerRevisionUpdateAction,
    )
    from bb_remediate.patching.package_upgrade_strategy import PackageUpgradeAction
    from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickAction


RevisionAction: TypeAlias = (
    "RecipeCherryPickAction | LayerRevisionUpdateAction | PackageUpgradeAction"
)


@dataclass(frozen=True)
class RevisionCandidate:
    """Represent one strategy option considered during whole-task planning.

    Attributes:
        strategy: Strategy that can execute this candidate.
        action: Strategy-specific information required for execution.
        covered_requirements: Recipe and finding IDs addressed by this
            candidate. Required versions remain sourced from the layer task.
        impact_rank: Relative impact rank; lower values indicate less impact.
        evidence: Evidence supporting candidate selection.
    """

    strategy: PatcherStrategy
    action: RevisionAction
    covered_requirements: frozenset[tuple[str, str]]
    impact_rank: int
    evidence: tuple[str, ...]

    def __post_init__(self) -> None:
        """Normalize and validate the strategy identifier."""
        object.__setattr__(self, "strategy", PatcherStrategy(self.strategy))


@dataclass(frozen=True)
class StrategyEvaluation:
    """Candidates and explicit reasons why strategy options are unavailable."""

    candidates: tuple[RevisionCandidate, ...] = ()
    unavailable_reasons: tuple[str, ...] = ()
    record_changes: tuple[RemediationRecordChange, ...] = ()
    requires_manual_resolution: bool = False


@dataclass(frozen=True)
class StrategyOutcome:
    """Result and provenance returned after executing one candidate."""

    succeeded: bool
    reason: str = ""
    evidence: tuple[str, ...] = ()
    record_changes: tuple[RemediationRecordChange, ...] = ()
    requires_manual_resolution: bool = False


class RevisionStrategy(Protocol):
    """Define the common evaluation and execution interface."""

    @property
    def name(self) -> PatcherStrategy:
        """Return the stable identifier for this strategy."""
        ...

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Find viable candidates without mutating the workspace.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Candidate set and any unavailable-strategy explanations.
        """
        ...

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Execute and validate a candidate selected by the planner.

        Args:
            candidate: Candidate previously returned by this strategy.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            Structured result of execution and required validation.
        """
        ...
