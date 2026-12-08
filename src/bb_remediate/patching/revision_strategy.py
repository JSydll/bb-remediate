"""Strategy interfaces and candidate models for layer remediation."""

from dataclasses import dataclass
from typing import Literal, Protocol, TypeAlias

from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace

RevisionStrategyName: TypeAlias = Literal[
    "recipe_cherry_pick",
    "layer_revision_update",
    "package_upgrade",
]


@dataclass(frozen=True)
class RecipeCherryPickAction:
    """Describe an upstream recipe commit to publish through a layer fork.

    Attributes:
        recipe: Recipe updated by the commit.
        upstream_commit: Existing upstream commit to cherry-pick.
        target_version: Recipe version provided by the commit.
        fork_url: Configured durable fork for the task's community layer.
    """

    recipe: str
    upstream_commit: str
    target_version: str
    fork_url: str


@dataclass(frozen=True)
class LayerRevisionUpdateAction:
    """Describe a stable revision update for the task's community layer.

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

    strategy: RevisionStrategyName
    action: RevisionAction
    covered_requirements: frozenset[tuple[str, str]]
    impact_rank: int
    evidence: tuple[str, ...]


class RevisionStrategy(Protocol):
    """Define the common evaluation and execution interface."""

    @property
    def name(self) -> RevisionStrategyName:
        """Return the stable identifier for this strategy."""
        ...

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        """Find viable candidates without mutating the workspace.

        Args:
            task: Requirements for exactly one community layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable candidates. If none are available, return an empty tuple.
        """
        ...

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Execute and validate a candidate selected by the planner.

        Args:
            candidate: Candidate previously returned by this strategy.
            task: Requirements for the candidate's community layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            ``True`` when execution and its required validation succeed;
            otherwise ``False``.
        """
        ...


class RecipeCherryPickStrategy:
    """Find and apply upstream recipe commits through a configured layer fork."""

    @property
    def name(self) -> Literal["recipe_cherry_pick"]:
        """Return the recipe cherry-pick strategy identifier."""

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        """Find unambiguous upstream recipe commits without changing the task.

        Args:
            task: Requirements for exactly one community layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable candidate commits, or an empty tuple if none are available.
        """

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Publish the selected change and validate its reproducible layer pin.

        Args:
            candidate: Recipe commit candidate selected by the planner.
            task: Requirements for the candidate's community layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            ``True`` when execution and its required validation succeed;
            otherwise ``False``.
        """


class LayerRevisionUpdateStrategy:
    """Find and apply an acceptable stable revision for the task's layer."""

    @property
    def name(self) -> Literal["layer_revision_update"]:
        """Return the layer revision update strategy identifier."""

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        """Assess stable layer revisions and their product-wide impact.

        Args:
            task: Requirements for exactly one community layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable revision candidates, or an empty tuple if none are available.
        """

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Apply and validate the selected layer revision.

        Args:
            candidate: Revision candidate selected by the planner.
            task: Requirements for the candidate's community layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            ``True`` when execution and its required validation succeed;
            otherwise ``False``.
        """


class PackageUpgradeStrategy:
    """Find and create product-owned recipe upgrades as a last resort.

    An implementation may use ``devtool`` to produce and validate the upgrade.
    """

    @property
    def name(self) -> Literal["package_upgrade"]:
        """Return the package upgrade strategy identifier."""

    def evaluate(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        """Identify recipe requirements eligible for product-owned upgrades.

        Args:
            task: Requirements for exactly one community layer.
            workspace: Prepared workspace to inspect.

        Returns:
            Viable upgrade candidates, or an empty tuple if none are available.
        """

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        """Create and validate the selected product-owned recipe upgrade.

        Args:
            candidate: Upgrade candidate selected by the planner.
            task: Requirements for the candidate's community layer.
            workspace: Prepared workspace for the selected action.

        Returns:
            ``True`` when execution and its required validation succeed;
            otherwise ``False``.
        """
