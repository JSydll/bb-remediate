"""Strategy interfaces and candidate models for layer remediation."""

import hashlib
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
from bb_remediate.patching.layer_fork import LayerForkManager
from bb_remediate.patching.patcher_config import PatcherConfig
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class RecipeCherryPickAction:
    """Describe an upstream recipe commit to publish through a layer fork.

    Attributes:
        recipe: Recipe updated by the commit.
        upstream_commit: Existing upstream commit to cherry-pick.
        target_version: Recipe version provided by the commit.
        allowed_paths: Reviewed repository-relative paths changed by the commit.
    """

    recipe: str
    upstream_commit: str
    target_version: str
    allowed_paths: tuple[str, ...] = ()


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


def _advertised_ref(git: GitClient, repo: Path, url: str, commit: str) -> str | None:
    if not git.origin_matches(repo, url, fetch_only=True):
        raise RuntimeError("Layer origin does not match the product setup")
    refs = git.list_remote_branches(repo, "", include_tags_and_oids=True)
    return next(
        (ref.removesuffix("^{}") for ref, oid in refs.items() if oid == commit),
        None,
    )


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

    def __init__(
        self,
        git: GitClient,
        resolver: LayerSetupResolver,
        bitbake: Bitbake,
        config: PatcherConfig,
    ) -> None:
        """Configure collaborators used to validate and publish recipe commits."""
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake
        self.config = config
        self.forks = LayerForkManager(git, resolver, config)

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
        try:
            return self._evaluate(task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyEvaluation(unavailable_reasons=(str(exc),))

    def _evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        if not self.config.is_writable(task.name):
            raise RuntimeError(f"Layer {task.name} is not configured as writable")
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        if not repo.is_relative_to(root):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        repository.setup.validate_base(root, repo)
        url = repository.setup.get_remote_url(root, repo)
        if not self.git.origin_matches(repo, url):
            raise RuntimeError("Layer origin does not match the product setup")
        records = {}
        for package in task.package_tasks:
            for record in package.records.values():
                key = (record.recipe, record.vulnerability_id)
                if key in records and records[key] != record:
                    raise RuntimeError(
                        "Conflicting reviewed records for one recipe finding"
                    )
                records[key] = record
        grouped: dict[tuple[str, str, str, tuple[str, ...]], set[tuple[str, str]]] = {}
        reasons = []
        for package in task.package_tasks:
            for vulnerability, record in package.get_revision_records().items():
                if record.strategy != self.name:
                    continue
                if (
                    record.layer != task.name
                    or record.recipe != package.name
                    or record.vulnerability_id != vulnerability
                    or not record.cherry_pick_commit
                    or not record.cherry_pick_target_version
                    or not record.cherry_pick_paths
                ):
                    reasons.append(
                        f"{package.name}/{vulnerability} requires a reviewed commit, "
                        "target version and changed paths"
                    )
                    continue
                paths = tuple(sorted(record.cherry_pick_paths))
                key = (
                    package.name,
                    record.cherry_pick_commit,
                    record.cherry_pick_target_version,
                    paths,
                )
                grouped.setdefault(key, set()).add((package.name, vulnerability))
        candidates = []
        for (recipe, commit, version, paths), coverage in grouped.items():
            try:
                self._validate_candidate(
                    workspace, repository.layer_path, repo, url, recipe, commit, paths
                )
            except (RuntimeError, ValueError, TypeError, OSError) as exc:
                reasons.append(f"{recipe}: {exc}")
                continue
            candidates.append(
                RevisionCandidate(
                    strategy=self.name,
                    action=RecipeCherryPickAction(recipe, commit, version, paths),
                    covered_requirements=frozenset(coverage),
                    impact_rank=1,
                    evidence=("Reviewed upstream commit and changed paths",),
                )
            )
        return StrategyEvaluation(tuple(candidates), tuple(reasons))

    def _validate_candidate(
        self,
        workspace: Workspace,
        layer: Path,
        repo: Path,
        url: str,
        recipe: str,
        commit: str,
        paths: tuple[str, ...],
    ) -> None:
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
            raise RuntimeError("Reviewed commit must be a full Git object ID")
        source, _ = self.bitbake.get_recipe_source_and_version(workspace, layer, recipe)
        recipe_dir = source.parent
        allowed = [Path(path) for path in paths]
        if len(set(allowed)) != len(allowed) or any(
            path.is_absolute()
            or ".." in path.parts
            or path == Path(".")
            or str(path).startswith(":")
            or not (repo / path).resolve().is_relative_to(recipe_dir)
            for path in allowed
        ):
            raise RuntimeError(
                "Reviewed paths must be unique files in the recipe directory"
            )
        ref = _advertised_ref(self.git, repo, url, commit)
        if ref is None:
            raise RuntimeError(
                "Reviewed commit is not an advertised fork branch or tag tip"
            )
        if not self.git.fetch_ref(repo, ref, update_tracking=False):
            raise RuntimeError("Unable to fetch layer remote ref")
        changed = self.git.list_changed_files(repo, commit)
        if not changed or set(changed) != set(allowed):
            raise RuntimeError("Commit changes do not match the reviewed file paths")
        if _advertised_ref(self.git, repo, url, commit) is None:
            raise RuntimeError("Reviewed commit is no longer advertised by the fork")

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
            raise RuntimeError("Recipe candidate no longer matches the reviewed record")
        action = candidate.action
        if not isinstance(action, RecipeCherryPickAction):
            raise TypeError("Expected a recipe cherry-pick candidate")
        repository = self.resolver.resolve(workspace, task.name)
        base = repository.setup.validate_base(workspace.root, repository.repo_path)
        branch_key = "\0".join(
            (
                task.name,
                task.feature_branch or "",
                action.recipe,
                action.upstream_commit,
                base,
            )
        )
        branch = f"bb-remediate/{hashlib.sha256(branch_key.encode()).hexdigest()[:24]}"
        change = self.forks.prepare(workspace, task.name, branch)
        try:
            change.cherry_pick(
                action.upstream_commit, [Path(p) for p in action.allowed_paths]
            )
            requirements = {
                action.recipe: [
                    record.first_fixed_version
                    for package in task.package_tasks
                    if package.name == action.recipe
                    for vulnerability, record in package.get_revision_records().items()
                    if (package.name, vulnerability) in candidate.covered_requirements
                ]
            }
            evidence = self.bitbake.verify_recipe_versions(
                workspace,
                repository.layer_path,
                requirements,
                expected_versions={action.recipe: action.target_version},
            )
            if not self.bitbake.build(workspace, action.recipe):
                raise RuntimeError(f"BitBake build failed for {action.recipe}")
            evidence += (f"{action.recipe}: build passed",)
            paths = change.publish_and_pin()
            if not self.git.commit_paths(
                workspace.root,
                paths,
                f"Pin {task.name} recipe update for {action.recipe}",
            ):
                raise RuntimeError("Unable to commit the product layer pin")
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            raise RuntimeError(
                f"{exc}; the layer branch or product setup may have changed"
            ) from exc
        return StrategyOutcome(True, "Recipe commit validated and pinned", evidence)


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
        if _advertised_ref(self.git, repository.repo_path, url, target) is None:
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
        ref = _advertised_ref(self.git, repo, url, action.target_revision)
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
        if _advertised_ref(self.git, repo, url, action.target_revision) is None:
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
