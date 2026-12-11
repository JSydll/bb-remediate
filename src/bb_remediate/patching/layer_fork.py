"""Commit and publish layer changes before updating the product pin."""

import re
from dataclasses import dataclass, field
from pathlib import Path

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.resolver import (
    LayerRepository,
    LayerSetupResolver,
)
from bb_remediate.patching.patcher_config import PatcherConfig
from bb_remediate.workspace import Workspace


@dataclass
class LayerForkChange:
    """A stateful helper for one prepared downstream layer-repository change.

    Captures the validated base revision, local feature branch, repository and setup URL
    for verification before publication.
    """

    git: GitClient
    workspace: Workspace
    repository: LayerRepository
    branch: str
    base_revision: str
    remote_url: str = field(repr=False)
    revision: str | None = None

    def cherry_pick(self, commit: str, allowed_paths: list[Path]) -> str:
        """Cherry-pick a single-parent commit confined to approved paths.

        This checks file scope, not whether the change fixes a finding; the
        caller must validate the recipe version and build separately.

        Args:
            commit: Full object ID of the upstream commit.
            allowed_paths: Repository-relative files or directories in scope.

        Returns:
            The resulting full commit ID.

        Raises:
            RuntimeError: If validation or the cherry-pick fails. A conflict
                may leave the layer repository in a cherry-pick state.
        """
        repo = self.repository.repo_path
        self._validate_unmodified_branch()
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
            raise RuntimeError("Cherry-pick requires a full Git object ID")
        self._validate_paths(allowed_paths)
        changed = self.git.list_changed_files(repo, commit)
        if not changed or any(
            not any(
                path == allowed or path.is_relative_to(allowed)
                for allowed in allowed_paths
            )
            for path in changed
        ):
            raise RuntimeError("Cherry-pick changes files outside the approved scope")
        if not self.git.cherry_pick(repo, commit):
            raise RuntimeError("Layer cherry-pick failed; inspect the layer repository")
        revision = self.git.head_commit(repo)
        if revision == self.base_revision or not self.git.is_clean(repo):
            raise RuntimeError("Cherry-pick did not produce a clean new revision")
        self.revision = revision
        return revision

    def commit(self, paths: list[Path], message: str) -> str:
        """Commit selected layer paths without including unrelated changes.

        Args:
            paths: Layer-repository-relative files to commit.
            message: Commit message.

        Returns:
            The resulting full commit ID.

        Raises:
            RuntimeError: If the branch, files or commit are unsafe.
        """
        repo = self.repository.repo_path
        self._validate_unmodified_branch()
        self._validate_paths(paths)
        if not self.git.commit_paths(repo, paths, message):
            raise RuntimeError("Unable to commit layer changes")
        revision = self.git.head_commit(repo)
        if revision == self.base_revision or not self.git.is_clean(repo):
            raise RuntimeError("Layer commit did not produce a clean new revision")
        self.revision = revision
        return revision

    def _validate_unmodified_branch(self) -> None:
        repo = self.repository.repo_path
        if self.revision is not None:
            raise RuntimeError("Layer change has already been committed")
        if self.git.current_branch(repo) != self.branch:
            raise RuntimeError("Layer branch changed since preparation")
        if self.git.head_commit(repo) != self.base_revision:
            raise RuntimeError("Layer revision changed since preparation")

    def _validate_paths(self, paths: list[Path]) -> None:
        repo = self.repository.repo_path
        if not paths or any(
            path.is_absolute()
            or ".." in path.parts
            or str(path).startswith(":")
            or path == Path(".")
            or not (repo / path).resolve().is_relative_to(repo)
            for path in paths
        ):
            raise RuntimeError("Layer commit paths must be inside the repository")

    def publish_and_pin(self) -> list[Path]:
        """Publish the new layer branch, then update the product declaration.

        Returns:
            Product-repository-relative setup paths to commit.

        Raises:
            RuntimeError: If validation, publication or pinning fails. A
                publication may have succeeded before a later failure.
        """
        revision = self.revision
        if revision is None:
            raise RuntimeError("Layer changes must be committed before publication")
        root = self.workspace.root.resolve()
        repo = self.repository.repo_path
        setup = self.repository.setup
        if self.git.head_commit(repo) != revision:
            raise RuntimeError("Layer revision changed after commit")
        if self.git.current_branch(repo) != self.branch or not self.git.is_clean(repo):
            raise RuntimeError("Layer branch is not checked out and clean")
        if setup.get_remote_url(root, repo) != self.remote_url:
            raise RuntimeError("Layer setup remote changed since preparation")
        if (
            self.git.head_commit_at_ref(repo, setup.get_declared_revision(root, repo))
            != self.base_revision
        ):
            raise RuntimeError("Layer setup revision changed since preparation")
        try:
            allowed = [repo.relative_to(root)]
        except ValueError:
            allowed = []
        if not self.git.is_clean(root, allowed_paths=allowed):
            raise RuntimeError("Product worktree has unrelated changes")
        if not self.git.push_branch(
            repo, self.branch, only_if_absent=True, no_follow_tags=True
        ):
            raise RuntimeError("Unable to publish new layer branch")
        if not self.git.fetch_ref(repo, self.branch):
            raise RuntimeError("Unable to verify published layer branch")
        if self.git.head_commit_at_ref(repo, f"origin/{self.branch}") != revision:
            raise RuntimeError("Published layer revision differs from the commit")
        return setup.pin(
            root,
            repo,
            base_revision=self.base_revision,
            target_revision=revision,
        )


class LayerForkManager:
    """Prepare downstream layer branches for reproducible publication."""

    def __init__(
        self, git: GitClient, resolver: LayerSetupResolver, config: PatcherConfig
    ) -> None:
        self.git = git
        self.resolver = resolver
        self.config = config

    def prepare(self, workspace: Workspace, layer: str, branch: str) -> LayerForkChange:
        """Verify the layer setup and create a branch at its exact base.

        Args:
            workspace: Prepared BitBake workspace.
            layer: BitBake layer name explicitly configured as a fork.
            branch: New branch to create in the layer repository.

        Returns:
            A prepared change for committing and publishing layer files.

        Raises:
            RuntimeError: If ownership, setup or branch preparation is unsafe.
        """
        if not self.config.is_writable(layer):
            raise RuntimeError(f"Layer {layer} is not configured as writable")
        repository = self.resolver.resolve(workspace, layer)
        root = workspace.root.resolve()
        if not repository.repo_path.is_relative_to(root):
            raise RuntimeError("Layer repository must be isolated inside the workspace")
        base = repository.setup.validate_base(root, repository.repo_path)
        url = repository.setup.get_remote_url(root, repository.repo_path)
        if not self.git.origin_matches(repository.repo_path, url):
            raise RuntimeError("Layer origin does not match the product setup")
        if not self.git.create_branch(repository.repo_path, branch, base):
            raise RuntimeError("Unable to create layer branch")
        return LayerForkChange(self.git, workspace, repository, branch, base, url)
