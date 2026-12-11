"""Apply explicitly reviewed recipe commits through a configured layer fork."""

import hashlib
import re
from pathlib import Path

from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import LayerSetupResolver
from bb_remediate.patching.layer_fork import LayerForkManager
from bb_remediate.patching.patcher_config import PatcherConfig
from bb_remediate.patching.revision_strategy import (
    RecipeCherryPickAction,
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


class RecipeCherryPickOperations:
    """Evaluate and publish reviewed single-recipe commits."""

    def __init__(
        self,
        git: GitClient,
        resolver: LayerSetupResolver,
        recipes: BitbakeRecipes,
        config: PatcherConfig,
    ) -> None:
        self.git = git
        self.resolver = resolver
        self.recipes = recipes
        self.config = config
        self.forks = LayerForkManager(git, resolver, config)

    def evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        """Validate reviewed commits and their recipe-specific file scope.

        Args:
            task: Layer task with approved package records.
            workspace: Prepared BitBake workspace.

        Returns:
            Candidates and explicit reasons for unavailable requirements.
        """
        try:
            return self._evaluate(task, workspace)
        except (RuntimeError, ValueError, TypeError, OSError) as exc:
            return StrategyEvaluation(unavailable_reasons=(str(exc),))

    def _evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        if not self.config.is_fork(task.name):
            raise RuntimeError(f"Layer {task.name} is not configured as a fork")
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        if not repo.is_relative_to(root):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        repository.setup.validate_base(root, repo)
        url = repository.setup.remote_url(root, repo)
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
        for package in task.packages:
            for vulnerability in package.first_fixed_versions:
                if (
                    package.strategies.get(vulnerability)
                    != "recipe_version_update_cherrypick"
                ):
                    continue
                record = records.get((package.recipe, vulnerability))
                if (
                    record is None
                    or record.layer != task.name
                    or not record.upstream_commit
                    or not record.cherry_pick_target_version
                    or not record.cherry_pick_paths
                ):
                    reasons.append(
                        f"{package.recipe}/{vulnerability} requires a reviewed commit, "
                        "target version and changed paths"
                    )
                    continue
                paths = tuple(sorted(record.cherry_pick_paths))
                key = (
                    package.recipe,
                    record.upstream_commit,
                    record.cherry_pick_target_version,
                    paths,
                )
                grouped.setdefault(key, set()).add((package.recipe, vulnerability))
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
                    strategy="recipe_version_update_cherrypick",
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
        source, _ = self.recipes.recipe_metadata(workspace, layer, recipe)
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
        ref = self.git.advertised_ref(repo, url, commit)
        if ref is None:
            raise RuntimeError(
                "Reviewed commit is not an advertised fork branch or tag tip"
            )
        self.git.fetch_ref(repo, ref)
        changed = self.git.commit_changed_paths(repo, commit)
        if not changed or set(changed) != set(allowed):
            raise RuntimeError("Commit changes do not match the reviewed file paths")
        if self.git.advertised_ref(repo, url, commit) is None:
            raise RuntimeError("Reviewed commit is no longer advertised by the fork")

    def execute(
        self,
        candidate: RevisionCandidate,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> StrategyOutcome:
        """Cherry-pick, validate and publish a reviewed recipe commit.

        Args:
            candidate: Previously evaluated recipe candidate.
            task: Layer task with approved requirements.
            workspace: Prepared BitBake workspace.

        Returns:
            Outcome with recipe evidence or a failure reason.
        """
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
                    package.first_fixed_versions[vulnerability]
                    for package in task.packages
                    if package.recipe == action.recipe
                    for recipe, vulnerability in candidate.covered_requirements
                    if recipe == action.recipe
                ]
            }
            evidence = self.recipes.verify(
                workspace,
                repository.layer_path,
                requirements,
                expected_versions={action.recipe: action.target_version},
            )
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
