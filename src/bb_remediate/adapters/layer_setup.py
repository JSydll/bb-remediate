"""Read and update supported product layer setup declarations."""

import re
from pathlib import Path
from typing import Protocol

from bb_remediate.adapters.git_client import GitClient


class LayerSetupNotFound(RuntimeError):
    """A setup file does not declare the requested repository."""


class LayerSetup(Protocol):
    """Interface for intentionally extensible product layer setups."""

    def declared_revision(self, product_root: Path, repo: Path) -> str:
        """Return the revision recorded by the product setup."""
        ...

    def remote_url(self, product_root: Path, repo: Path) -> str:
        """Return the unique remote declared for this repository."""
        ...

    def validate_base(self, product_root: Path, repo: Path) -> str:
        """Validate and return the checked-out base commit."""
        ...

    def pin(
        self,
        product_root: Path,
        repo: Path,
        *,
        base_revision: str,
        target_revision: str,
    ) -> list[Path]:
        """Persist the target revision and return paths to commit."""
        ...


class SubmoduleLayerSetup:
    """Manage a Git submodule pin in its immediate superproject."""

    def __init__(self, git: GitClient) -> None:
        self.git = git

    def declared_revision(self, product_root: Path, repo: Path) -> str:
        """Return the committed submodule gitlink.

        Args:
            product_root: Root of the superproject worktree.
            repo: Root of the submodule worktree.

        Returns:
            Full object ID recorded by the superproject.

        Raises:
            RuntimeError: If the repository is not an immediate submodule.
        """
        path = self._relative_path(product_root, repo)
        if not self.git.has_submodule_definition(product_root, path):
            raise RuntimeError(f"No unique submodule definition for {path}")
        return self.git.submodule_revision(product_root, path, staged=False)

    def remote_url(self, product_root: Path, repo: Path) -> str:
        """Return the URL declared in the superproject's ``.gitmodules``.

        Args:
            product_root: Root of the superproject worktree.
            repo: Root of the submodule worktree.

        Returns:
            The unique declared submodule URL.

        Raises:
            RuntimeError: If the submodule declaration is missing or ambiguous.
        """
        return self.git.submodule_url(
            product_root, self._relative_path(product_root, repo)
        )

    def validate_base(self, product_root: Path, repo: Path) -> str:
        """Check that the clean checkout matches the committed gitlink.

        Args:
            product_root: Root of the superproject worktree.
            repo: Root of the submodule worktree.

        Returns:
            The full, verified base revision.

        Raises:
            RuntimeError: If either worktree is dirty or the pin has drifted.
        """
        base = self.declared_revision(product_root, repo)
        if not self.git.is_clean(repo) or not self.git.is_clean(product_root):
            raise RuntimeError("Product and submodule worktrees must be clean")
        if self.git.head_commit(repo) != base:
            raise RuntimeError(
                f"Submodule checkout does not match declaration for {repo}"
            )
        return base

    def pin(
        self,
        product_root: Path,
        repo: Path,
        *,
        base_revision: str,
        target_revision: str,
    ) -> list[Path]:
        """Stage a checked-out revision after validating the original gitlink.

        Args:
            product_root: Root of the superproject worktree.
            repo: Root of the submodule worktree.
            base_revision: Gitlink checked before changing the checkout.
            target_revision: Full commit ID now checked out in the submodule.

        Returns:
            Superproject-relative path to commit.

        Raises:
            RuntimeError: If the checkout, index or worktrees are unsafe.
        """
        path = self._relative_path(product_root, repo)
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", target_revision):
            raise RuntimeError("Submodule target must be a full Git object ID")
        if self.declared_revision(product_root, repo) != base_revision:
            raise RuntimeError(f"Submodule declaration changed for {path}")
        if (
            self.git.submodule_revision(product_root, path, staged=True)
            != base_revision
        ):
            raise RuntimeError(f"Submodule gitlink is already staged for {path}")
        if self.git.head_commit(repo) != target_revision or not self.git.is_clean(repo):
            raise RuntimeError(f"Submodule checkout is not clean at target for {path}")
        if not self.git.has_only_changes(product_root, [path]):
            raise RuntimeError(f"Superproject has unrelated changes for {path}")
        self.git.stage_submodule(product_root, path)
        if (
            self.git.submodule_revision(product_root, path, staged=True)
            != target_revision
        ):
            raise RuntimeError(f"Failed to stage target gitlink for {path}")
        return [path]

    def _relative_path(self, product_root: Path, repo: Path) -> Path:
        root = product_root.resolve()
        repo = repo.resolve()
        if (
            self.git.repository_root(root) != root
            or self.git.repository_root(repo) != repo
        ):
            raise RuntimeError("Expected Git worktree roots for product and submodule")
        try:
            path = repo.relative_to(root)
        except ValueError as exc:
            raise RuntimeError(f"Submodule {repo} is outside {root}") from exc
        if not path.parts:
            raise RuntimeError("Submodule and superproject cannot be the same worktree")
        return path
