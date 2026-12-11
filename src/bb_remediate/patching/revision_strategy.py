"""Strategy interfaces and candidate models for layer remediation."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol, TypeAlias

from bb_remediate.adapters.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.resolver import (
    LayerRepository,
    LayerSetupResolver,
)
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
    """

    recipe: str
    upstream_commit: str
    target_version: str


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

    def __init__(
        self, git: GitClient, resolver: LayerSetupResolver, bitbake: Bitbake
    ) -> None:
        """Configure collaborators used to inspect and validate layer revisions."""
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake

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
        try:
            return self._evaluate(task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyEvaluation(unavailable_reasons=(str(exc),))

    def _evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        record = task.remediation_record
        if record is None or record.layer != task.name:
            raise RuntimeError("A matching reviewed layer record is required")
        if not record.rationale.strip() or not record.side_effects.strip():
            raise RuntimeError(
                "The reviewed layer record needs rationale and side effects"
            )
        target = record.recommended_revision
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", target):
            raise RuntimeError(
                "The reviewed layer revision must be a full Git object ID"
            )
        coverage = frozenset(
            (package.name, vulnerability)
            for package in task.package_tasks
            for vulnerability, finding in package.get_revision_records().items()
            if finding.strategy == self.name
            and vulnerability in record.affected_vulnerabilities
        )
        if not coverage:
            raise RuntimeError(
                "The reviewed layer record covers no approved requirements"
            )
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        if not repository.repo_path.is_relative_to(root):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        base = repository.setup.validate_base(root, repository.repo_path)
        if (
            self.git.head_commit_at_ref(repository.repo_path, record.current_revision)
            != base
        ):
            raise RuntimeError("Reviewed layer base does not match the product setup")
        if base == target:
            raise RuntimeError("Reviewed layer revision is already checked out")
        url = repository.setup.get_remote_url(root, repository.repo_path)
        if self._advertised_ref(repository.repo_path, url, target) is None:
            raise RuntimeError(
                "Reviewed revision is not an advertised remote branch or tag tip"
            )
        return StrategyEvaluation(
            candidates=(
                RevisionCandidate(
                    strategy=self.name,
                    action=LayerRevisionUpdateAction(
                        base_revision=base,
                        target_revision=target,
                        impact_assessment=record.side_effects,
                    ),
                    covered_requirements=coverage,
                    impact_rank=10,
                    evidence=(record.rationale,),
                ),
            )
        )

    def _advertised_ref(self, repo: Path, url: str, commit: str) -> str | None:
        if not self.git.origin_matches(repo, url, fetch_only=True):
            raise RuntimeError("Layer origin does not match the product setup")
        refs = self.git.list_remote_branches(repo, "", include_tags_and_oids=True)
        return next(
            (ref.removesuffix("^{}") for ref, oid in refs.items() if oid == commit),
            None,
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
        try:
            return self._execute(candidate, task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyOutcome(False, str(exc))

    def _execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        evaluation = self._evaluate(task, workspace)
        if candidate not in evaluation.candidates:
            raise RuntimeError("Layer candidate no longer matches the reviewed record")
        action = candidate.action
        if not isinstance(action, LayerRevisionUpdateAction):
            raise TypeError("Expected a layer revision update candidate")
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        if repository.setup.validate_base(root, repo) != action.base_revision:
            raise RuntimeError("Layer base changed before checkout")
        url = repository.setup.get_remote_url(root, repo)
        ref = self._advertised_ref(repo, url, action.target_revision)
        if ref is None:
            raise RuntimeError(
                "Reviewed revision is no longer advertised by the remote"
            )
        if not self.git.fetch_ref(repo, ref, update_tracking=False):
            raise RuntimeError("Unable to fetch layer remote ref")
        if (
            self.git.head_commit_at_ref(repo, action.target_revision)
            != action.target_revision
        ):
            raise RuntimeError("Fetched revision does not match the reviewed commit")
        if self._advertised_ref(repo, url, action.target_revision) is None:
            raise RuntimeError(
                "Reviewed revision is no longer advertised by the remote"
            )
        if not self.git.checkout_detached(repo, action.target_revision):
            raise RuntimeError("Unable to check out layer revision")
        try:
            return self._validate_and_pin(candidate, task, workspace, repository)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            raise RuntimeError(
                f"{exc}; the layer checkout or product setup may have changed"
            ) from exc

    def _validate_and_pin(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
    ) -> StrategyOutcome:
        action = candidate.action
        if not isinstance(action, LayerRevisionUpdateAction):
            raise TypeError("Expected a layer revision update candidate")
        root = workspace.root.resolve()
        repo = repository.repo_path
        requirements: dict[str, list[str]] = {}
        for package in task.package_tasks:
            for vulnerability, record in package.get_revision_records().items():
                if (package.name, vulnerability) in candidate.covered_requirements:
                    requirements.setdefault(package.name, []).append(
                        record.first_fixed_version
                    )
        evidence = self.bitbake.verify_recipe_versions(
            workspace, repository.layer_path, requirements
        )
        for recipe in sorted(requirements):
            if not self.bitbake.build(workspace, recipe):
                raise RuntimeError(f"BitBake build failed for {recipe}")
        evidence += tuple(f"{recipe}: build passed" for recipe in sorted(requirements))
        paths = repository.setup.pin(
            root,
            repo,
            base_revision=action.base_revision,
            target_revision=action.target_revision,
        )
        if not self.git.commit_paths(root, paths, f"Update {task.name} layer revision"):
            raise RuntimeError("Unable to commit the product layer pin")
        return StrategyOutcome(True, "Layer revision validated and pinned", evidence)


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
