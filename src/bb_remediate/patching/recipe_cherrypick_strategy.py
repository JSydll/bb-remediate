"""Recipe commit cherry-pick revision strategy."""

import hashlib
import json
import re
from dataclasses import dataclass, replace
from pathlib import Path

from bb_remediate import PATCH_BRANCH_PREFIX
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import find_advertised_ref
from bb_remediate.adapters.layer_setup.manager import LayerRepository, LayerSetupManager
from bb_remediate.adapters.pullrequest_backend import PullRequest, PullRequestBackend
from bb_remediate.adapters.upstream.layer_history import LayerHistory
from bb_remediate.diagnostics import traced
from bb_remediate.patching.downstream_layer import (
    DownstreamLayerChange,
    DownstreamLayerManager,
)
from bb_remediate.patching.patcher_config import PatcherConfig, PatcherStrategy
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class RecipeCherryPickAction:
    """Describe an upstream recipe commit to publish through a downstream layer.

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
class DownstreamLayerPullRequest:
    """Verified remote proposal and the approved recipe requirements."""

    layer_branch: str
    target_branch: str
    base_revision: str
    proposed_revision: str
    recipe: str
    target_version: str
    requirements: dict[str, str]
    upstream_commit: str
    paths: tuple[str, ...]
    layer_pull_request: str = ""
    landed_revision: str = ""


@traced
class RecipeCherryPickStrategy:
    """Use an upstream recipe version-bump commit through a configured downstream layer.

    The resulting downstream revision is published and pinned in the product's layer
    setup so the change is reproducible.
    """

    def __init__(
        self,
        git: GitClient,
        resolver: LayerSetupManager,
        bitbake: Bitbake,
        config: PatcherConfig,
        pr_backend: PullRequestBackend,
        history: LayerHistory | None = None,
    ) -> None:
        """Configure collaborators used to validate and publish recipe commits.

        Args:
            git: Git operations for layer and product repositories.
            resolver: Resolver for the product's layer setup.
            bitbake: Recipe version and build validation.
            config: Layer-specific patching settings.
            pr_backend: Pull-request operations for the layer review.
            history: Optional upstream history adapter.
        """
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake
        self.config = config
        self.pr_backend = pr_backend
        self.history = history or LayerHistory(git, resolver, bitbake)
        self.downstream = DownstreamLayerManager(git, resolver, config)

    @property
    def name(self) -> PatcherStrategy:
        """Return the recipe cherry-pick strategy identifier."""
        return PatcherStrategy.RECIPE_CHERRY_PICK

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
            required commits or downstream prerequisites are unavailable. A missing
            review target requires manual resolution.
        """
        settings = self.config.upstream_layers.get(task.name)
        if (
            settings
            and settings.writable
            and (
                not settings.downstream_branch or not settings.downstream_branch.strip()
            )
        ):
            return StrategyEvaluation(
                unavailable_reasons=(
                    f"Layer {task.name} requires a review target branch",
                ),
                requires_manual_resolution=True,
            )
        try:
            return self._evaluate(task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyEvaluation(unavailable_reasons=(str(exc),))

    def _evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        repository, base = self._get_evaluation_prerequisites(task, workspace)
        upstream_branch = self._get_upstream_branch(task, workspace, repository, base)
        self._validate_reviewed_records(task)
        grouped, reasons = self._group_reviewed_candidates(task)
        candidates = self._evaluate_grouped_candidates(
            workspace,
            repository,
            base,
            upstream_branch,
            grouped,
            reasons,
        )
        return StrategyEvaluation(tuple(candidates), tuple(reasons))

    def _get_evaluation_prerequisites(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> tuple[LayerRepository, str]:
        if not self.config.is_writable(task.name):
            raise RuntimeError(f"Layer {task.name} is not configured as writable")
        layer_config = self.config.upstream_layers[task.name]
        if (
            not layer_config.downstream_branch
            or not layer_config.downstream_branch.strip()
        ):
            raise RuntimeError(f"Layer {task.name} requires a review target branch")
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        if not repo.is_relative_to(root):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        base = repository.setup.validate_base(root, repo)
        url = repository.setup.get_remote_url(root, repo)
        if not self.git.origin_matches(repo, url):
            raise RuntimeError("Layer origin does not match the product setup")
        return repository, base

    def _get_upstream_branch(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
        base: str,
    ) -> str:
        layer_config = self.config.upstream_layers[task.name]
        tracked = self.history.get_tracked_tip(
            workspace, task.name, layer_config.upstream_branch
        )
        if tracked.repository.repo_path != repository.repo_path or tracked.base != base:
            raise RuntimeError("Tracked upstream history does not match the layer base")
        return tracked.branch

    @staticmethod
    def _validate_reviewed_records(task: LayerRemediationTask) -> None:
        records = {}
        for package in task.package_tasks:
            for record in package.records.values():
                key = (record.recipe, record.vulnerability_id)
                if key in records and records[key] != record:
                    raise RuntimeError(
                        "Conflicting reviewed records for one recipe finding"
                    )
                records[key] = record

    def _group_reviewed_candidates(
        self, task: LayerRemediationTask
    ) -> tuple[
        dict[tuple[str, str, str, tuple[str, ...]], set[tuple[str, str]]],
        list[str],
    ]:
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
        return grouped, reasons

    def _evaluate_grouped_candidates(
        self,
        workspace: Workspace,
        repository: LayerRepository,
        base: str,
        upstream_branch: str,
        grouped: dict[tuple[str, str, str, tuple[str, ...]], set[tuple[str, str]]],
        reasons: list[str],
    ) -> list[RevisionCandidate]:
        candidates = []
        for (recipe, commit, version, paths), coverage in grouped.items():
            try:
                self._validate_candidate(
                    workspace,
                    repository.layer_path,
                    repository.repo_path,
                    base,
                    upstream_branch,
                    recipe,
                    commit,
                    paths,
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
        return candidates

    def _validate_candidate(
        self,
        workspace: Workspace,
        layer: Path,
        repo: Path,
        base: str,
        upstream_branch: str,
        recipe: str,
        commit: str,
        paths: tuple[str, ...],
    ) -> None:
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
            raise RuntimeError("Reviewed commit must be a full Git object ID")
        if not self.git.fetch_ref(repo, upstream_branch):
            raise RuntimeError(f"Unable to fetch upstream branch {upstream_branch}")
        upstream_tip = f"origin/{upstream_branch}"
        if not self.git.is_merged(repo, base, commit):
            raise RuntimeError("Reviewed commit does not descend from the product base")
        if not self.git.is_merged(repo, commit, upstream_tip):
            raise RuntimeError("Reviewed commit is not on the tracked upstream branch")
        self._validate_recipe_paths(workspace, layer, repo, recipe, commit, paths)

    def _validate_recipe_paths(
        self,
        workspace: Workspace,
        layer: Path,
        repo: Path,
        recipe: str,
        commit: str,
        paths: tuple[str, ...],
    ) -> None:
        source, _ = self.bitbake.get_recipe_source_and_version(workspace, layer, recipe)
        allowed = [Path(path) for path in paths]
        if (
            not allowed
            or len(set(allowed)) != len(allowed)
            or any(
                path.is_absolute()
                or ".." in path.parts
                or path == Path(".")
                or str(path).startswith(":")
                or not (repo / path).resolve().is_relative_to(source.parent)
                for path in allowed
            )
        ):
            raise RuntimeError(
                "Reviewed paths must be unique files in the recipe directory"
            )
        changed = self.git.list_changed_files(repo, commit)
        if not changed or set(changed) != set(allowed):
            raise RuntimeError("Commit changes do not match the reviewed file paths")

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Publish a validated cherry-pick, open its layer PR, and pin it.

        Args:
            candidate: Recipe commit candidate selected by the planner.
            task: Requirements for the candidate's upstream layer.
            workspace: Prepared workspace whose layer setup will be updated.

        Returns:
            The execution result, including evidence that the pinned downstream
            revision provides the required recipe version and the affected
            package builds successfully. Execution failures require manual
            resolution and may leave published or local changes.
        """
        if candidate.strategy != self.name:
            return StrategyOutcome(
                succeeded=False,
                reason=f"Candidate does not belong to {self.name}",
            )
        try:
            return self._execute(candidate, task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyOutcome(False, str(exc), requires_manual_resolution=True)

    def _execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        action = self._validate_selected_candidate(candidate, task, workspace)
        repository = self.resolver.resolve(workspace, task.name)
        if not task.feature_branch:
            raise RuntimeError("Product feature branch is required")
        if self.git.current_branch(workspace.root) != task.feature_branch:
            raise RuntimeError("Product feature branch is not checked out")
        target_branch = self.config.upstream_layers[task.name].downstream_branch
        if not target_branch:
            raise RuntimeError("Layer review target branch is required")
        if self.load_downstream_pull_request(task, workspace) is not None:
            raise RuntimeError("Downstream proposal already exists; resume it instead")
        base = repository.setup.validate_base(workspace.root, repository.repo_path)
        self._validate_review_target(repository.repo_path, base, target_branch, action)
        branch, _, _ = self._proposal_identity(task, workspace)
        change = self.downstream.prepare(workspace, task.name, branch)
        try:
            evidence, pull_request = self._execute_prepared_change(
                candidate,
                task,
                workspace,
                repository,
                change,
                action,
                target_branch,
                base,
            )
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            if (
                change.revision
                and self.git.is_clean(repository.repo_path)
                and self.git.head_commit(repository.repo_path) == change.revision
                and repository.setup.get_declared_revision(
                    workspace.root, repository.repo_path
                )
                == base
                and not self.git.checkout_detached(repository.repo_path, base)
            ):
                raise RuntimeError(
                    f"{exc}; unable to restore the downstream checkout"
                ) from exc
            raise RuntimeError(
                f"{exc}; the layer branch or product setup may have changed"
            ) from exc
        return StrategyOutcome(
            True, "Recipe commit validated and pinned", (*evidence, pull_request)
        )

    def _validate_selected_candidate(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> RecipeCherryPickAction:
        evaluation = self._evaluate(task, workspace)
        if candidate not in evaluation.candidates:
            raise RuntimeError("Recipe candidate no longer matches the reviewed record")
        action = candidate.action
        if not isinstance(action, RecipeCherryPickAction):
            raise TypeError("Expected a recipe cherry-pick candidate")
        requirements = frozenset(
            (package.name, finding)
            for package in task.package_tasks
            for finding in package.get_revision_records()
        )
        if candidate.covered_requirements != requirements:
            raise RuntimeError("Multiple revision actions require manual coordination")
        return action

    def _validate_review_target(
        self,
        repo: Path,
        base: str,
        target_branch: str,
        action: RecipeCherryPickAction,
    ) -> None:
        if not self.git.fetch_ref(repo, target_branch):
            raise RuntimeError("Unable to fetch the layer review target")
        if not self.git.is_merged(repo, base, f"origin/{target_branch}"):
            raise RuntimeError("Layer review target does not contain the product base")
        if self.git.is_merged(repo, action.upstream_commit, f"origin/{target_branch}"):
            raise RuntimeError(
                "Layer review target already contains the reviewed commit"
            )
        if not self.git.is_merged(repo, base, action.upstream_commit):
            raise RuntimeError("Reviewed commit does not descend from the product base")

    def _execute_prepared_change(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
        change: DownstreamLayerChange,
        action: RecipeCherryPickAction,
        target_branch: str,
        base: str,
    ) -> tuple[tuple[str, ...], str]:
        change.cherry_pick(
            action.upstream_commit, [Path(p) for p in action.allowed_paths]
        )
        evidence = self._validate_prepared_recipe(
            candidate, task, workspace, repository.layer_path, action
        )
        review = DownstreamLayerPullRequest(
            layer_branch=change.branch,
            target_branch=target_branch,
            base_revision=base,
            proposed_revision=change.revision or "",
            recipe=action.recipe,
            target_version=action.target_version,
            requirements={
                vulnerability: record.first_fixed_version
                for package in task.package_tasks
                if package.name == action.recipe
                for vulnerability, record in package.get_revision_records().items()
                if (package.name, vulnerability) in candidate.covered_requirements
            },
            upstream_commit=action.upstream_commit,
            paths=action.allowed_paths,
        )
        return evidence, self._publish_change(
            task, workspace, repository, change, review
        )

    def _validate_prepared_recipe(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
        layer: Path,
        action: RecipeCherryPickAction,
    ) -> tuple[str, ...]:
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
            layer,
            requirements,
            expected_versions={action.recipe: action.target_version},
        )
        if not self.bitbake.build(workspace, action.recipe):
            raise RuntimeError(f"BitBake build failed for {action.recipe}")
        return evidence + (f"{action.recipe}: build passed",)

    def _publish_change(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
        change: DownstreamLayerChange,
        review: DownstreamLayerPullRequest,
    ) -> str:
        repo = repository.repo_path
        change.publish()
        pull_request = self._create_layer_pull_request(repo, task, review)
        review = replace(review, layer_pull_request=pull_request)
        if self._check_layer_pull_request(repo, review).state != "OPEN":
            raise RuntimeError("New layer pull request is not open")
        if not self.git.fetch_ref(repo, review.layer_branch) or (
            self.git.head_commit_at_ref(repo, f"origin/{review.layer_branch}")
            != review.proposed_revision
        ):
            raise RuntimeError("Layer proposal changed after PR creation")
        paths = change.pin()
        if not self.git.commit(
            workspace.root,
            f"Pin {task.name} recipe update for {review.recipe}",
            paths=paths,
        ):
            raise RuntimeError("Unable to commit the product layer pin")
        return pull_request

    def _create_layer_pull_request(
        self, repo: Path, task: LayerRemediationTask, review: DownstreamLayerPullRequest
    ) -> str:
        pull_request = self.pr_backend.create_pull_request(
            repo,
            review.layer_branch,
            review.target_branch,
            f"Update {review.recipe} for {task.name}",
            f"Validated recipe update for product branch `{task.feature_branch}`.",
        )
        if not pull_request:
            raise RuntimeError("Unable to open layer pull request")
        return pull_request

    def _proposal_identity(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> tuple[str, RecipeCherryPickAction, dict[str, str]]:
        if not task.feature_branch:
            raise RuntimeError("Product feature branch is required")
        settings = self.config.upstream_layers.get(task.name)
        if not settings or not settings.writable or not settings.downstream_branch:
            raise RuntimeError("Writable downstream repository and target are required")
        records = [
            (package.name, finding, record)
            for package in task.package_tasks
            for finding, record in package.get_revision_records().items()
        ]
        if not records:
            raise RuntimeError("Downstream proposal has no approved requirements")
        recipe, _, first = records[0]
        action = RecipeCherryPickAction(
            recipe,
            first.cherry_pick_commit or "",
            first.cherry_pick_target_version or "",
            tuple(sorted(first.cherry_pick_paths)),
        )
        if (
            not action.upstream_commit
            or not action.target_version
            or not action.allowed_paths
        ):
            raise RuntimeError("Downstream proposal has incomplete approved evidence")
        requirements: dict[str, str] = {}
        for name, finding, record in records:
            if (
                name != action.recipe
                or record.layer != task.name
                or record.recipe != name
                or record.vulnerability_id != finding
                or record.strategy != self.name
                or record.cherry_pick_commit != action.upstream_commit
                or record.cherry_pick_target_version != action.target_version
                or tuple(sorted(record.cherry_pick_paths)) != action.allowed_paths
                or finding in requirements
            ):
                raise RuntimeError(
                    "Multiple or conflicting revision actions require manual coordination"
                )
            requirements[finding] = record.first_fixed_version
        key = json.dumps(
            [
                self.git.get_origin_url(workspace.root),
                task.feature_branch,
                task.name,
                settings.downstream_branch,
                action.recipe,
                action.upstream_commit,
                action.target_version,
                action.allowed_paths,
                sorted(requirements.items()),
            ],
            separators=(",", ":"),
            ensure_ascii=True,
        )
        branch = f"{PATCH_BRANCH_PREFIX}{hashlib.sha256(key.encode()).hexdigest()[:32]}"
        return branch, action, requirements

    def load_downstream_pull_request(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> DownstreamLayerPullRequest | None:
        """Discover the downstream proposal from its deterministic remote branch.

        Args:
            task: Layer task with approved requirements and product branch.
            workspace: Workspace containing the product and downstream layer.

        Returns:
            The verified remote proposal, or ``None`` when none exists.

        Raises:
            RuntimeError: If remote history or approved evidence is unsafe.
        """
        branch, action, requirements = self._proposal_identity(task, workspace)
        repository = self.resolver.resolve(workspace, task.name)
        repo = repository.repo_path
        root = workspace.root.resolve()
        if not repo.is_relative_to(root) or not self.git.origin_matches(
            repo, repository.setup.get_remote_url(root, repo)
        ):
            raise RuntimeError("Downstream repository does not match product setup")
        identifier, pr, target = self._find_layer_pull_request(repo, branch, task.name)
        proposal = self._get_proposal_revision(repo, branch, pr)
        if proposal is None:
            return None
        proposed, branch_exists = proposal
        review = DownstreamLayerPullRequest(
            branch,
            target,
            "",
            proposed,
            action.recipe,
            action.target_version,
            requirements,
            action.upstream_commit,
            action.allowed_paths,
            identifier,
        )
        self._fetch_proposal_evidence(workspace, repository, review)
        if not self.git.has_commit(repo, proposed):
            landed = self._recover_deleted_proposal(
                task, workspace, repository, review, pr, branch_exists
            )
            return replace(review, base_revision=landed, landed_revision=landed)
        return replace(
            review, base_revision=self._validated_proposal_base(repo, review)
        )

    def _find_layer_pull_request(
        self, repo: Path, branch: str, layer: str
    ) -> tuple[str, PullRequest | None, str]:
        history = self.pr_backend.list_all(repo, branch)
        if not isinstance(history, dict):
            raise TypeError("Invalid downstream pull-request history")
        matches = [
            (identifier, state)
            for identifier, (source, state) in history.items()
            if source == branch
        ]
        if len(matches) > 1:
            raise RuntimeError("Ambiguous downstream pull-request history")
        identifier = matches[0][0] if matches else ""
        pr = self.pr_backend.get_pull_request(repo, identifier) if identifier else None
        target = self.config.upstream_layers[layer].downstream_branch
        if not target:
            raise RuntimeError("Downstream target branch is required")
        if pr and (
            pr.source_branch != branch
            or pr.target_branch != target
            or pr.state != matches[0][1]
        ):
            raise RuntimeError("Downstream pull request does not match approved task")
        return identifier, pr, target

    def _get_proposal_revision(
        self, repo: Path, branch: str, pr: PullRequest | None
    ) -> tuple[str, bool] | None:
        branch_exists = self.git.remote_branch_exists(repo, branch)
        if branch_exists:
            if not self.git.fetch_ref(repo, branch):
                raise RuntimeError("Cannot fetch downstream proposal")
            proposed = self.git.head_commit_at_ref(repo, f"origin/{branch}")
            if pr and pr.source_revision != proposed:
                raise RuntimeError("Downstream proposal branch changed")
        elif pr:
            proposed = pr.source_revision
        else:
            return None
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", proposed):
            raise RuntimeError("Invalid downstream proposal revision")
        return proposed, branch_exists

    def _fetch_proposal_evidence(
        self,
        workspace: Workspace,
        repository: LayerRepository,
        review: DownstreamLayerPullRequest,
    ) -> None:
        root = workspace.root.resolve()
        repo = repository.repo_path
        url = repository.setup.get_remote_url(root, repo)
        ref = find_advertised_ref(self.git, repo, url, review.upstream_commit)
        if ref and not self.git.fetch_ref(repo, ref, update_tracking=False):
            raise RuntimeError("Cannot fetch approved upstream commit")
        if not self.git.fetch_ref(repo, review.target_branch):
            raise RuntimeError("Cannot fetch downstream target")
        self._validate_recipe_paths(
            workspace,
            repository.layer_path,
            repo,
            review.recipe,
            review.upstream_commit,
            review.paths,
        )

    def _recover_deleted_proposal(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
        review: DownstreamLayerPullRequest,
        pr: PullRequest | None,
        branch_exists: bool,
    ) -> str:
        repo = repository.repo_path
        root = workspace.root.resolve()
        if branch_exists or not pr or pr.state != "MERGED":
            raise RuntimeError("Downstream proposal commit is unavailable")
        landed = pr.merged_revision
        if (
            not landed
            or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", landed)
            or self.git.current_branch(root) != task.feature_branch
            or repository.setup.get_declared_revision(root, repo) != landed
        ):
            raise RuntimeError("Downstream proposal commit is unavailable")
        if not self.git.is_merged(repo, landed, f"origin/{review.target_branch}"):
            raise RuntimeError("Downstream merge is not on its target branch")
        if not self.git.same_commit_patch(repo, review.upstream_commit, landed):
            raise RuntimeError("Downstream merge differs from approved commit")
        return landed

    def _validated_proposal_base(
        self, repo: Path, review: DownstreamLayerPullRequest
    ) -> str:
        if not self.git.same_commit_patch(
            repo, review.upstream_commit, review.proposed_revision
        ):
            raise RuntimeError("Downstream proposal differs from approved commit")
        base = self.git.head_commit_at_ref(repo, f"{review.proposed_revision}^")
        if not self.git.is_merged(repo, base, review.upstream_commit):
            raise RuntimeError("Approved commit does not descend from proposal base")
        if not self.git.is_merged(repo, base, f"origin/{review.target_branch}"):
            raise RuntimeError("Downstream target does not contain proposal base")
        return base

    def resume_downstream_pull_request(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> tuple[DownstreamLayerPullRequest, bool]:
        """Resume a downstream PR and validate its landed product pin.

        Args:
            task: Layer task with approved requirements and product branch.
            workspace: Workspace containing the product and downstream layer.

        Returns:
            The verified PR and whether its landed revision is validated.

        Raises:
            RuntimeError: If the review, PR, branch, pin, or validation is unsafe.
        """
        review = self.load_downstream_pull_request(task, workspace)
        if review is None:
            raise RuntimeError(
                "Missing downstream proposal; manual resolution required"
            )
        repository = self.resolver.resolve(workspace, task.name)
        repo = repository.repo_path
        if not review.layer_pull_request:
            review = self._open_missing_layer_pull_request(
                task, workspace, repository, review
            )
        pr = self._check_layer_pull_request(repo, review)
        if pr.state == "CLOSED":
            raise RuntimeError("Layer pull request closed without merging")
        if pr.state not in {"OPEN", "MERGED"}:
            raise RuntimeError("Unknown layer pull request state")
        if pr.state == "OPEN":
            return self._resume_open_layer_pull_request(task, workspace, repo, review)
        return self._resume_merged_layer_pull_request(task, workspace, repo, review, pr)

    def _open_missing_layer_pull_request(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repository: LayerRepository,
        review: DownstreamLayerPullRequest,
    ) -> DownstreamLayerPullRequest:
        repo = repository.repo_path
        root = workspace.root.resolve()
        if repository.setup.get_declared_revision(root, repo) != review.base_revision:
            raise RuntimeError("Product base differs from downstream proposal")
        if not self.git.checkout_detached(repo, review.proposed_revision):
            raise RuntimeError("Cannot check out downstream proposal")
        try:
            self.bitbake.verify_recipe_versions(
                workspace,
                repository.layer_path,
                {review.recipe: list(review.requirements.values())},
                expected_versions={review.recipe: review.target_version},
            )
            if not self.bitbake.build(workspace, review.recipe):
                raise RuntimeError(f"BitBake build failed for {review.recipe}")
            if not self.git.is_clean(repo):
                raise RuntimeError("Recipe validation changed the layer worktree")
            pull_request = self._create_layer_pull_request(repo, task, review)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            if self.git.is_clean(repo) and not self.git.checkout_detached(
                repo, review.base_revision
            ):
                raise RuntimeError(
                    f"{exc}; unable to restore the downstream checkout"
                ) from exc
            raise
        return replace(review, layer_pull_request=pull_request)

    def _resume_open_layer_pull_request(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repo: Path,
        review: DownstreamLayerPullRequest,
    ) -> tuple[DownstreamLayerPullRequest, bool]:
        if not self.git.fetch_ref(repo, review.layer_branch) or (
            self.git.head_commit_at_ref(repo, f"origin/{review.layer_branch}")
            != review.proposed_revision
        ):
            raise RuntimeError("Layer proposal branch changed")
        self._ensure_product_pin(task, workspace, review, review.proposed_revision)
        return review, False

    def _resume_merged_layer_pull_request(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        repo: Path,
        review: DownstreamLayerPullRequest,
        pr: PullRequest,
    ) -> tuple[DownstreamLayerPullRequest, bool]:
        landed = pr.merged_revision
        if not landed or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", landed):
            raise RuntimeError("Layer PR has no valid landed revision")
        if review.landed_revision and review.landed_revision != landed:
            raise RuntimeError("Layer PR landed revision changed")
        if not self.git.fetch_ref(repo, review.target_branch):
            raise RuntimeError("Unable to fetch the layer review target")
        target_ref = f"origin/{review.target_branch}"
        if not self.git.is_merged(repo, landed, target_ref) or not self.git.is_merged(
            repo, review.base_revision, target_ref
        ):
            raise RuntimeError("Layer PR merge is not on its expected target branch")
        self._ensure_product_pin(task, workspace, review, landed)
        return replace(review, landed_revision=landed), True

    def cleanup_downstream_pull_request(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> None:
        """Delete a merged downstream branch after its product PR is published.

        Args:
            task: Layer task whose published product pin has been validated.
            workspace: Workspace containing the product and downstream layer.

        Raises:
            RuntimeError: If safe recovery or guarded deletion cannot be verified.
        """
        review = self.load_downstream_pull_request(task, workspace)
        if review is None or not review.layer_pull_request:
            raise RuntimeError("Downstream pull request is unavailable for cleanup")
        repository = self.resolver.resolve(workspace, task.name)
        repo = repository.repo_path
        pr = self._check_layer_pull_request(repo, review)
        landed = pr.merged_revision
        if (
            pr.state != "MERGED"
            or not landed
            or repository.setup.get_declared_revision(workspace.root, repo) != landed
        ):
            raise RuntimeError("Downstream merge and product pin are not ready")
        if not self.git.remote_branch_exists(repo, review.layer_branch):
            return
        if not self.git.fetch_ref(repo, review.target_branch) or not self.git.is_merged(
            repo, landed, f"origin/{review.target_branch}"
        ):
            raise RuntimeError("Downstream merge is not on its target branch")
        upstream_available = self.git.is_merged(
            repo, review.upstream_commit, f"origin/{review.target_branch}"
        )
        if not upstream_available:
            refs = self.git.list_remote_branches(repo, "", include_tags_and_oids=True)
            upstream_available = any(
                oid == review.upstream_commit
                and ref.removesuffix("^{}") != f"refs/heads/{review.layer_branch}"
                for ref, oid in refs.items()
            )
        if not upstream_available:
            raise RuntimeError("Approved upstream commit would be unavailable")
        if not self.git.is_merged(
            repo, review.proposed_revision, landed
        ) and not self.git.same_commit_patch(repo, review.upstream_commit, landed):
            raise RuntimeError("Cannot safely recover after downstream branch deletion")
        if not self.git.delete_remote_branch(
            repo, review.layer_branch, review.proposed_revision
        ):
            raise RuntimeError("Unable to delete unchanged downstream branch")

    def _check_layer_pull_request(
        self, repo: Path, review: DownstreamLayerPullRequest
    ) -> PullRequest:
        pr = self.pr_backend.get_pull_request(repo, review.layer_pull_request)
        if (
            pr.source_branch != review.layer_branch
            or pr.target_branch != review.target_branch
            or pr.source_revision != review.proposed_revision
        ):
            raise RuntimeError(
                "Layer pull request does not match the recorded branches"
            )
        return pr

    def _ensure_product_pin(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
        review: DownstreamLayerPullRequest,
        target: str,
    ) -> None:
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        current = repository.setup.get_declared_revision(root, repo)
        allowed = {review.base_revision, review.proposed_revision}
        if review.landed_revision:
            allowed.add(review.landed_revision)
        if (
            current == review.base_revision and current != target and task.is_resumable
        ) or (current not in allowed and current != target):
            raise RuntimeError("Product layer pin changed during review")
        if self.git.head_commit(repo) != target and not self.git.checkout_detached(
            repo, target
        ):
            raise RuntimeError("Unable to check out reviewed layer revision")
        try:
            self.bitbake.verify_recipe_versions(
                workspace,
                repository.layer_path,
                {review.recipe: list(review.requirements.values())},
                expected_versions={review.recipe: review.target_version},
            )
            if not self.bitbake.build(workspace, review.recipe):
                raise RuntimeError(f"BitBake build failed for {review.recipe}")
            if not self.git.is_clean(repo):
                raise RuntimeError("Recipe validation changed the layer worktree")
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            if current != target and not self.git.checkout_detached(repo, current):
                raise RuntimeError(
                    f"{exc}; unable to restore the previous layer checkout"
                ) from exc
            raise
        if current != target:
            paths = repository.setup.pin(
                root, repo, base_revision=current, target_revision=target
            )
            if not self.git.commit(
                root, f"Pin {task.name} downstream revision", paths=paths
            ):
                raise RuntimeError("Unable to commit the reviewed product pin")
