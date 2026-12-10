"""Strategy interfaces and candidate models for layer remediation."""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, TypeAlias

from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class RecipeCherryPickAction:
    """Describe an upstream recipe commit to publish through a layer fork.

    Attributes:
        recipe: Recipe updated by the commit.
        upstream_commit: Existing upstream commit to cherry-pick.
        target_version: Recipe version provided by the commit.
        fork_url: Configured durable fork for the task's upstream layer.
    """

    recipe: str
    upstream_commit: str
    target_version: str
    fork_url: str


@dataclass(frozen=True)
class LayerRevisionUpdateAction:
    """Describe a stable revision update for the task's upstream layer.

    Attributes:
        base_revision: Current revision of the task's layer.
        target_revision: Stable revision proposed for the layer.
        impact_assessment: Evidence describing changes and risks.
    """

    base_revision: str
    target_revision: str
    impact_assessment: str


@dataclass(frozen=True)
class PackageUpgradeAction:
    """Describe a product-owned upgrade of one recipe.

    Attributes:
        recipe: Recipe to upgrade in the product layer.
        target_version: Version proposed for the recipe.

    The implementation may use ``devtool`` to create the upgrade.
    """

    recipe: str
    target_version: str


RevisionAction: TypeAlias = (
    RecipeCherryPickAction | LayerRevisionUpdateAction | PackageUpgradeAction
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

    strategy: str
    action: RevisionAction
    covered_requirements: frozenset[tuple[str, str]]
    impact_rank: int
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class FirstFixedVersionRevision:
    """Report a revised first fixed version for one recipe and finding.

    Attributes:
        recipe: Recipe associated with the finding.
        vulnerability_id: Finding identifier.
        first_fixed_version: Earliest fixed version, or empty if unknown.
    """

    recipe: str
    vulnerability_id: str
    first_fixed_version: str


@dataclass(frozen=True)
class StrategyEvaluation:
    """Candidates and explicit reasons why strategy options are unavailable."""

    candidates: tuple[RevisionCandidate, ...] = ()
    unavailable_reasons: tuple[str, ...] = ()
    fixed_version_revisions: tuple[FirstFixedVersionRevision, ...] = ()


@dataclass(frozen=True)
class StrategyOutcome:
    """Result and provenance returned after executing one candidate."""

    succeeded: bool
    reason: str = ""
    evidence: tuple[str, ...] = ()
    fixed_version_revisions: tuple[FirstFixedVersionRevision, ...] = ()


class RevisionStrategyOperations(Protocol):
    """Injectable strategy-specific discovery and execution operations."""

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Discover candidates without mutating the workspace.

        Args:
            task: Layer remediation task to evaluate.
            workspace: Prepared workspace used for candidate discovery.

        Returns:
            Evaluation containing candidates or availability reasons.
        """
        ...

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Execute and validate one candidate.

        Args:
            candidate: Candidate selected for execution.
            task: Layer remediation task associated with the candidate.
            workspace: Prepared workspace in which to execute the candidate.

        Returns:
            Outcome describing execution and validation success.
        """
        ...


class RevisionStrategy(Protocol):
    """Define the common evaluation and execution interface."""

    @property
    def name(self) -> str:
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


class _DelegatingStrategy:
    """Validate strategy-specific discovery and execution collaborators."""

    name: str

    def __init__(
        self,
        operations: RevisionStrategyOperations | None = None,
    ) -> None:
        self.operations = operations

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Evaluate the strategy using the configured operations.

        Args:
            task: Layer remediation task to evaluate.
            workspace: Workspace in which to perform discovery.

        Returns:
            Strategy evaluation describing available revisions or reasons for
            being unavailable.
        """
        if self.operations is None:
            return self._unconfigured_evaluation()
        evaluation = self.operations.evaluate(task, workspace)
        return evaluation

    def _unconfigured_evaluation(self) -> StrategyEvaluation:
        return StrategyEvaluation(
            unavailable_reasons=(f"{self.name} has no strategy operations configured",)
        )

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Execute a candidate revision using the configured operations.

        Args:
            candidate: Revision candidate to execute.
            task: Layer remediation task associated with the candidate.
            workspace: Workspace in which to apply and validate the revision.

        Returns:
            Outcome indicating whether execution and validation succeeded.
        """
        if self.operations is None:
            return self._failed_outcome(
                f"{self.name} has no strategy operations configured"
            )
        if not self._candidate_belongs(candidate):
            return self._failed_outcome(f"Candidate does not belong to {self.name}")
        return self.operations.execute(candidate, task, workspace)

    def _candidate_belongs(self, candidate: RevisionCandidate) -> bool:
        return candidate.strategy == self.name

    @staticmethod
    def _failed_outcome(reason: str) -> StrategyOutcome:
        return StrategyOutcome(succeeded=False, reason=reason)


class RecipeCherryPickStrategy(_DelegatingStrategy):
    """Find and apply upstream recipe commits through a configured layer fork."""

    @property
    def name(self) -> Literal["recipe_version_update_cherrypick"]:
        """Return the recipe cherry-pick strategy identifier."""
        return "recipe_version_update_cherrypick"

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Find unambiguous upstream recipe commits without changing the task.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable candidates and any explicit unavailability reasons.
        """
        return super().evaluate(task, workspace)

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Publish the selected change and validate its reproducible layer pin.

        Args:
            candidate: Recipe commit candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            Structured result of publishing and validating the pinned change.
        """
        return super().execute(candidate, task, workspace)


class LayerRevisionUpdateStrategy(_DelegatingStrategy):
    """Find and apply an acceptable stable revision for the task's layer."""

    @property
    def name(self) -> Literal["layer_revision_update"]:
        """Return the layer revision update strategy identifier."""
        return "layer_revision_update"

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Assess stable layer revisions and their product-wide impact.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable candidates and any explicit unavailability reasons.
        """
        return super().evaluate(task, workspace)

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Apply and validate the selected layer revision.

        Args:
            candidate: Revision candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            Structured result of applying and validating the layer revision.
        """
        return super().execute(candidate, task, workspace)


class PackageUpgradeStrategy(_DelegatingStrategy):
    """Find and create product-owned recipe upgrades as a last resort.

    An implementation may use ``devtool`` to produce and validate the upgrade.
    """

    def __init__(
        self,
        operations: RevisionStrategyOperations | None = None,
        *,
        build_sbom_path: Path | None = None,
    ) -> None:
        super().__init__(operations)
        self.build_sbom_path = build_sbom_path

    @property
    def name(self) -> Literal["package_upgrade"]:
        """Return the package upgrade strategy identifier."""
        return "package_upgrade"

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Identify recipe requirements eligible for product-owned upgrades.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable candidates and any explicit unavailability reasons.
        """
        if not self._has_sbom_validation_path():
            return self._missing_sbom_evaluation()
        return super().evaluate(task, workspace)

    def _has_sbom_validation_path(self) -> bool:
        return self.build_sbom_path is not None

    @staticmethod
    def _missing_sbom_evaluation() -> StrategyEvaluation:
        return StrategyEvaluation(
            unavailable_reasons=(
                "build_sbom_path is required for package-upgrade SBOM verification",
            )
        )

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Create and validate the selected product-owned recipe upgrade.

        Args:
            candidate: Upgrade candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            Structured result of creating and validating the package upgrade.
        """
        return super().execute(candidate, task, workspace)
