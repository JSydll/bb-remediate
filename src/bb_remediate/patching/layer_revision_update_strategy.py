"""Layer revision update strategy."""

import re
from dataclasses import dataclass

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import find_advertised_ref
from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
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


@traced
class LayerRevisionUpdateStrategy:
    """Select and apply an acceptable stable revision for an upstream layer."""

    def __init__(
        self, git: GitClient, resolver: LayerSetupManager, bitbake: Bitbake
    ) -> None:
        """Configure collaborators used to inspect and validate layer revisions."""
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake

    @property
    def name(self) -> PatcherStrategy:
        """Return the layer revision update strategy identifier."""
        return PatcherStrategy.LAYER_REVISION_UPDATE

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
        if find_advertised_ref(self.git, repository.repo_path, url, target) is None:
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
        ref = find_advertised_ref(self.git, repo, url, action.target_revision)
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
        if find_advertised_ref(self.git, repo, url, action.target_revision) is None:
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
        if not self.git.commit(root, f"Update {task.name} layer revision", paths=paths):
            raise RuntimeError("Unable to commit the product layer pin")
        return StrategyOutcome(True, "Layer revision validated and pinned", evidence)
