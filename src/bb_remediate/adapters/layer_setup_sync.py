"""Synchronize layer checkouts to committed product setup pins."""

import re
from pathlib import Path

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import (
    LayerRepository,
    LayerSetupResolver,
)
from bb_remediate.workspace import Workspace


class LayerSetupSync:
    """Keep an isolated layer checkout aligned with its product declaration."""

    def __init__(self, git: GitClient, resolver: LayerSetupResolver) -> None:
        self.git = git
        self.resolver = resolver

    def synchronize(self, workspace: Workspace, layer: str) -> None:
        """Check out the currently declared commit without discarding changes.

        Args:
            workspace: Prepared BitBake workspace.
            layer: BitBake layer name.

        Raises:
            RuntimeError: If the checkout, declaration or remote is unsafe.
        """
        self._synchronize_repositories(
            workspace, [self.resolver.resolve(workspace, layer)]
        )

    def synchronize_all(self, workspace: Workspace) -> None:
        """Synchronize every external layer after a product branch change.

        Args:
            workspace: Prepared BitBake workspace.

        Raises:
            RuntimeError: If any layer checkout or declaration is unsafe.
        """
        self._synchronize_repositories(workspace, self.resolver.resolve_all(workspace))

    def _synchronize_repositories(
        self, workspace: Workspace, repositories: list[LayerRepository]
    ) -> None:
        root = workspace.root.resolve()
        if any(not item.repo_path.is_relative_to(root) for item in repositories):
            raise RuntimeError(
                "Layer repositories must be isolated inside the workspace"
            )
        allowed = [item.repo_path.relative_to(root) for item in repositories]
        if not self.git.is_index_clean(root) or not self.git.has_only_changes(
            root, allowed
        ):
            raise RuntimeError("Product worktree has unrelated changes")
        if any(not self.git.is_clean(item.repo_path) for item in repositories):
            raise RuntimeError("A layer worktree has uncommitted changes")
        for repository in repositories:
            self._synchronize_repository(root, repository)
        for repository in repositories:
            repository.setup.validate_base(root, repository.repo_path)

    def _synchronize_repository(self, root: Path, repository: LayerRepository) -> None:
        repo = repository.repo_path
        revision = repository.setup.declared_revision(root, repo)
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
            raise RuntimeError(
                "Layer setup must pin a full Git object ID for synchronization"
            )
        if self.git.head_commit(repo) != revision:
            try:
                available = self.git.resolve_commit(repo, revision) == revision
            except RuntimeError:
                available = False
            if not available:
                url = repository.setup.remote_url(root, repo)
                ref = self.git.advertised_ref(repo, url, revision)
                if ref is None:
                    raise RuntimeError(
                        "Pinned layer revision is not locally available or advertised"
                    )
                self.git.fetch_ref(repo, ref)
                if self.git.resolve_commit(repo, revision) != revision:
                    raise RuntimeError(
                        "Fetched layer revision does not match the product pin"
                    )
            self.git.checkout_detached(repo, revision)
        if self.git.head_commit(repo) != revision:
            raise RuntimeError("Layer checkout does not match the product pin")
