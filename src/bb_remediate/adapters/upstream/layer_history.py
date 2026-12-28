"""Inspect upstream history for one BitBake layer."""

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import (
    LayerRepository,
    LayerSetupManager,
)
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class TrackedTip:
    """Describe a validated upstream branch tip.

    Attributes:
        repository: Resolved layer and its product setup.
        branch: Selected upstream branch name.
        base: Product-pinned revision.
        tip: Full object ID at the fetched branch tip.
    """

    repository: LayerRepository
    branch: str
    base: str
    tip: str


class LayerHistory:
    """Inspect read-only upstream facts for product layers."""

    def __init__(
        self,
        git: GitClient,
        resolver: LayerSetupManager,
        bitbake: Bitbake,
    ) -> None:
        """Configure adapters for Git, setup, and BitBake inspection.

        Args:
            git: Git operations used for remote and ancestry inspection.
            resolver: Adapter that maps a layer name to its repository and setup.
            bitbake: BitBake adapter retained for recipe inspection.
        """
        self.git = git
        self.resolver = resolver
        self.bitbake = bitbake

    def tracked_tip(
        self,
        workspace: Workspace,
        layer: str,
        upstream_branch: str | None = None,
    ) -> TrackedTip:
        """Resolve and validate the upstream tip tracked for a layer.

        The configured branch takes precedence over the setup declaration.
        If neither declares a branch, exactly one advertised branch containing
        the pinned revision must be identifiable.

        Args:
            workspace: Prepared product workspace.
            layer: Exact BitBake layer name.
            upstream_branch: Optional workflow-configured upstream branch.

        Returns:
            Selected branch, product base, and fetched tip.

        Raises:
            RuntimeError: If repository safety, origin, branch selection, or
                ancestry validation fails.
        """
        repository = self._resolved_repository(workspace, layer)
        root = workspace.root.resolve()
        repo = repository.repo_path
        base = repository.setup.validate_base(root, repo)
        self._validate_origin(repository, root)
        branch = upstream_branch
        if branch is not None:
            if not branch.strip():
                raise RuntimeError(f"Layer {layer} has an empty upstream branch")
        else:
            branch = repository.setup.get_tracked_branch(root, repo)
        if branch is None:
            branch = self._infer_unique_branch(repo, base, layer)

        if not self.git.fetch_ref(repo, branch):
            raise RuntimeError(f"Unable to fetch upstream branch {branch}")
        tip = self.git.head_commit_at_ref(repo, f"origin/{branch}")
        if not self.git.is_merged(repo, base, tip):
            raise RuntimeError(
                f"Pinned layer revision is not an ancestor of {layer}:{branch}"
            )
        return TrackedTip(repository, branch, base, tip)

    def _resolved_repository(
        self, workspace: Workspace, layer: str
    ) -> LayerRepository:
        repository = self.resolver.resolve(workspace, layer)
        if not repository.repo_path.resolve().is_relative_to(workspace.root.resolve()):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        return repository

    def _validate_origin(self, repository: LayerRepository, root: Path) -> None:
        url = repository.setup.get_remote_url(root, repository.repo_path)
        if not self.git.origin_matches(repository.repo_path, url, fetch_only=True):
            raise RuntimeError("Layer origin does not match the product setup")

    def _infer_unique_branch(self, repo: Path, base: str, layer: str) -> str:
        candidates = []
        for branch in self.git.list_remote_branches(repo, ""):
            if not self.git.fetch_ref(repo, branch):
                raise RuntimeError(f"Unable to fetch upstream branch {branch}")
            tip = self.git.head_commit_at_ref(repo, f"origin/{branch}")
            if self.git.is_merged(repo, base, tip):
                candidates.append(branch)
        if len(candidates) != 1:
            reason = "ambiguous" if candidates else "missing"
            raise RuntimeError(
                f"Layer {layer} has {reason} upstream branch selection"
            )
        return candidates[0]

