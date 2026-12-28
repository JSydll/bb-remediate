"""Interface for reading and updating the supported product layer setup declarations."""

import re
from abc import ABC, abstractmethod
from pathlib import Path

from bb_remediate.adapters.git_client import GitClient


def find_advertised_ref(
    git: GitClient, repo: Path, url: str, commit: str
) -> str | None:
    """Find an advertised branch or tag tip for a layer commit.

    Args:
        git: Git adapter.
        repo: Layer repository.
        url: Fetch URL declared by the product setup.
        commit: Full commit ID to find.

    Returns:
        Full branch or tag ref, or ``None`` if the commit is not advertised.

    Raises:
        RuntimeError: If the origin differs from the setup or cannot be inspected.
    """
    if not git.origin_matches(repo, url, fetch_only=True):
        raise RuntimeError("Layer origin does not match the product setup")
    refs = git.list_remote_branches(repo, "", include_tags_and_oids=True)
    return next(
        (ref.removesuffix("^{}") for ref, oid in refs.items() if oid == commit),
        None,
    )


class LayerSetupNotFound(RuntimeError):
    """A setup file does not declare the requested repository."""


class LayerSetup(ABC):
    """Base class for product layer setup declarations."""

    def __init__(self, git: GitClient) -> None:
        """Configure the Git adapter used for layer operations."""
        self.git = git

    def synchronize(self, product_root: Path, repo: Path) -> None:
        """Align a clean layer checkout with its declared full commit ID.

        The caller must first check the product index and all affected layers,
        and validate the product setup after synchronizing all repositories.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.

        Raises:
            RuntimeError: If the checkout, declaration, or remote is unsafe.
        """
        if not self.git.is_clean(repo):
            raise RuntimeError("A layer worktree has uncommitted changes")
        revision = self.get_declared_revision(product_root, repo)
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
            raise RuntimeError(
                "Layer setup must pin a full Git object ID for synchronization"
            )
        if self.git.head_commit(repo) != revision:
            try:
                available = self.git.head_commit_at_ref(repo, revision) == revision
            except RuntimeError:
                available = False
            if not available:
                url = self.get_remote_url(product_root, repo)
                ref = find_advertised_ref(self.git, repo, url, revision)
                if ref is None:
                    raise RuntimeError(
                        "Pinned layer revision is not locally available or advertised"
                    )
                if not self.git.fetch_ref(repo, ref, update_tracking=False):
                    raise RuntimeError("Unable to fetch layer remote ref")
                if self.git.head_commit_at_ref(repo, revision) != revision:
                    raise RuntimeError(
                        "Fetched layer revision does not match the product pin"
                    )
            if not self.git.checkout_detached(repo, revision):
                raise RuntimeError(f"Unable to check out layer revision in {repo}")
        if self.git.head_commit(repo) != revision:
            raise RuntimeError("Layer checkout does not match the product pin")

    @abstractmethod
    def get_declared_revision(self, product_root: Path, repo: Path) -> str:
        """Return the revision recorded by the product setup.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.

        Returns:
            Revision declared for the layer repository.

        Raises:
            RuntimeError: If the setup does not declare the repository.
        """
        ...

    @abstractmethod
    def get_tracked_branch(self, product_root: Path, repo: Path) -> str | None:
        """Return the upstream branch tracked by the setup, if declared.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.

        Returns:
            Declared branch name, or ``None`` when the setup does not track one.
        """
        ...

    @abstractmethod
    def get_remote_url(self, product_root: Path, repo: Path) -> str:
        """Return the unique remote declared for the layer repository.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.

        Returns:
            Configured Git URL for the layer repository.

        Raises:
            RuntimeError: If the setup does not declare one unique remote.
        """
        ...

    @abstractmethod
    def validate_base(self, product_root: Path, repo: Path) -> str:
        """Validate and return the checked-out base commit.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.

        Returns:
            Verified base commit for the layer repository.

        Raises:
            RuntimeError: If the checkout does not match a valid declaration.
        """
        ...

    @abstractmethod
    def pin(
        self,
        product_root: Path,
        repo: Path,
        *,
        base_revision: str,
        target_revision: str,
    ) -> list[Path]:
        """Persist the target revision and return paths to commit.

        Args:
            product_root: Root directory of the product setup.
            repo: Root directory of the layer repository.
            base_revision: Revision expected in the current setup declaration.
            target_revision: Revision to record in the product setup.

        Returns:
            Paths to the changed setup files, relative to the product root.

        Raises:
            RuntimeError: If the declaration or checkout cannot be safely updated.
        """
        ...
