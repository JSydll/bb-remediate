"""Product-owned package upgrade revision strategy."""

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.diagnostics import traced
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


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


@traced
class PackageUpgradeStrategy:
    """Create and validate product-owned upgrades for uncovered requirements.

    Use this strategy only when suitable upstream commits or acceptable layer
    revisions cannot provide the required versions. Preserve required recipe
    metadata, declare the fixes, and verify them in the build SBOM.
    """

    def __init__(self, *, build_sbom_path: Path | None = None) -> None:
        """Configure the SBOM used to verify package-upgrade results."""
        self.build_sbom_path = build_sbom_path

    @property
    def name(self) -> PatcherStrategy:
        """Return the package upgrade strategy identifier."""
        return PatcherStrategy.PACKAGE_UPGRADE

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
