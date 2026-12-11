"""Apply explicitly reviewed layer revisions using the product layer setup."""

import re

from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import (
    LayerRepository,
    LayerSetupResolver,
)
from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateAction,
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


class LayerRevisionOperations:
    """Evaluate and apply a reviewed layer record without guessing revisions."""

    def __init__(
        self, git: GitClient, resolver: LayerSetupResolver, recipes: BitbakeRecipes
    ) -> None:
        self.git = git
        self.resolver = resolver
        self.recipes = recipes

    def evaluate(
        self, task: LayerRemediationTask, workspace: Workspace
    ) -> StrategyEvaluation:
        """Check that the reviewed layer revision is available and applicable.

        Args:
            task: Layer task with a reviewed layer record.
            workspace: Prepared BitBake workspace.

        Returns:
            A candidate or an explicit reason the strategy is unavailable.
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
            (package.recipe, vulnerability)
            for package in task.packages
            for vulnerability in package.first_fixed_versions
            if package.strategies.get(vulnerability) == "layer_revision_update"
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
            self.git.resolve_commit(repository.repo_path, record.current_revision)
            != base
        ):
            raise RuntimeError("Reviewed layer base does not match the product setup")
        if base == target:
            raise RuntimeError("Reviewed layer revision is already checked out")
        url = repository.setup.remote_url(root, repository.repo_path)
        if self.git.advertised_ref(repository.repo_path, url, target) is None:
            raise RuntimeError(
                "Reviewed revision is not an advertised remote branch or tag tip"
            )
        return StrategyEvaluation(
            candidates=(
                RevisionCandidate(
                    strategy="layer_revision_update",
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
        """Fetch, validate and commit a reviewed layer revision.

        Args:
            candidate: Previously evaluated layer revision candidate.
            task: Layer task with approved requirements.
            workspace: Prepared BitBake workspace.

        Returns:
            Outcome with recipe evidence or a failure reason. On failure after
            checkout, the workspace may contain the partial change.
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
            raise RuntimeError("Layer candidate no longer matches the reviewed record")
        action = candidate.action
        if not isinstance(action, LayerRevisionUpdateAction):
            raise TypeError("Expected a layer revision update candidate")
        repository = self.resolver.resolve(workspace, task.name)
        root = workspace.root.resolve()
        repo = repository.repo_path
        if repository.setup.validate_base(root, repo) != action.base_revision:
            raise RuntimeError("Layer base changed before checkout")
        url = repository.setup.remote_url(root, repo)
        ref = self.git.advertised_ref(repo, url, action.target_revision)
        if ref is None:
            raise RuntimeError(
                "Reviewed revision is no longer advertised by the remote"
            )
        self.git.fetch_ref(repo, ref)
        if (
            self.git.resolve_commit(repo, action.target_revision)
            != action.target_revision
        ):
            raise RuntimeError("Fetched revision does not match the reviewed commit")
        if self.git.advertised_ref(repo, url, action.target_revision) is None:
            raise RuntimeError(
                "Reviewed revision is no longer advertised by the remote"
            )
        self.git.checkout_detached(repo, action.target_revision)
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
        for package in task.packages:
            for vulnerability, minimum in package.first_fixed_versions.items():
                if (package.recipe, vulnerability) in candidate.covered_requirements:
                    requirements.setdefault(package.recipe, []).append(minimum)
        evidence = self.recipes.verify(workspace, repository.layer_path, requirements)
        paths = repository.setup.pin(
            root,
            repo,
            base_revision=action.base_revision,
            target_revision=action.target_revision,
        )
        if not self.git.commit_paths(root, paths, f"Update {task.name} layer revision"):
            raise RuntimeError("Unable to commit the product layer pin")
        return StrategyOutcome(True, "Layer revision validated and pinned", evidence)
