"""Strategy interfaces and candidate models for layer remediation."""

from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, TypeAlias

from bb_remediate.patching import RemediationRecordChange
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
class StrategyEvaluation:
    """Candidates and explicit reasons why strategy options are unavailable."""

    candidates: tuple[RevisionCandidate, ...] = ()
    unavailable_reasons: tuple[str, ...] = ()
    record_changes: tuple[RemediationRecordChange, ...] = ()


@dataclass(frozen=True)
class StrategyOutcome:
    """Result and provenance returned after executing one candidate."""

    succeeded: bool
    reason: str = ""
    evidence: tuple[str, ...] = ()
    record_changes: tuple[RemediationRecordChange, ...] = ()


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


class RecipeCherryPickStrategy:
    """Use an upstream recipe version-bump commit through a configured layer fork.

    The resulting fork revision is published and pinned in the product's layer
    setup so the change is reproducible.
    """

    @property
    def name(self) -> Literal["recipe_version_update_cherrypick"]:
        """Return the recipe cherry-pick strategy identifier."""
        return "recipe_version_update_cherrypick"

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Find suitable upstream recipe commits for the task's requirements.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace whose checked-out layer revision is
                the base for candidate changes.

        Returns:
            Candidates with supporting evidence, or explicit reasons why
            required commits or fork prerequisites are unavailable.
        """
        return StrategyEvaluation(
            unavailable_reasons=(f"{self.name} strategy is not implemented",)
        )

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Publish the cherry-pick to the configured fork and pin its revision.

        Args:
            candidate: Recipe commit candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace whose layer setup will be updated.

        Returns:
            The execution result, including evidence that the pinned fork
            revision provides the required recipe version and the affected
            package builds successfully.
        """
        if candidate.strategy != self.name:
            return StrategyOutcome(
                succeeded=False,
                reason=f"Candidate does not belong to {self.name}",
            )
        return StrategyOutcome(
            succeeded=False,
            reason=f"{self.name} strategy is not implemented",
        )


class LayerRevisionUpdateStrategy:
    """Select and apply an acceptable stable revision for an upstream layer."""

    @property
    def name(self) -> Literal["layer_revision_update"]:
        """Return the layer revision update strategy identifier."""
        return "layer_revision_update"

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyEvaluation:
        """Assess stable revisions and their impact on the product.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace used to inspect the current layer
                revision and product setup.

        Returns:
            Candidates identifying stable revisions that satisfy requirements,
            with impact assessments and reasons for unavailable options.
        """
        return StrategyEvaluation(
            unavailable_reasons=(f"{self.name} strategy is not implemented",)
        )

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Apply the selected stable revision and validate its effects.

        Args:
            candidate: Revision candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace whose layer revision declaration
                will be updated.

        Returns:
            The execution result, including validation of revision references,
            required recipe versions, and affected package builds.
        """
        if candidate.strategy != self.name:
            return StrategyOutcome(
                succeeded=False,
                reason=f"Candidate does not belong to {self.name}",
            )
        return StrategyOutcome(
            succeeded=False,
            reason=f"{self.name} strategy is not implemented",
        )


class PackageUpgradeStrategy:
    """Create and validate product-owned upgrades for uncovered requirements.

    Use this strategy only when suitable upstream commits or acceptable layer
    revisions cannot provide the required versions. Preserve required recipe
    metadata, declare the fixes, and verify them in the build SBOM.
    """

    def __init__(
        self,
        *,
        build_sbom_path: Path | None = None,
    ) -> None:
        """Configure the SBOM used to verify package-upgrade results.

        Args:
            build_sbom_path: Path to the build SBOM used to confirm that
                addressed vulnerabilities are reported as patched.
        """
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
        """Identify recipe upgrades for requirements not covered upstream.

        Args:
            task: Requirements for exactly one upstream layer.
            workspace: Prepared workspace used to inspect recipe definitions
                and the configured build.

        Returns:
            Upgrade candidates when SBOM validation is configured, or an
            explicit reason why this strategy is unavailable.
        """
        if not self._has_sbom_validation_path():
            return self._missing_sbom_evaluation()
        return StrategyEvaluation(
            unavailable_reasons=(f"{self.name} strategy is not implemented",)
        )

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
        """Create and validate a product-owned recipe upgrade.

        Args:
            candidate: Upgrade candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace in which to update and build the
                product recipe.

        Returns:
            The execution result, including build and SBOM evidence that the
            required version is built and addressed vulnerabilities are
            reported as patched.
        """
        if candidate.strategy != self.name:
            return StrategyOutcome(
                succeeded=False,
                reason=f"Candidate does not belong to {self.name}",
            )
        return StrategyOutcome(
            succeeded=False,
            reason=f"{self.name} strategy is not implemented",
        )
