"""Interface for reading and updating the supported product layer setup declarations."""

from pathlib import Path
from typing import Protocol


class LayerSetupNotFound(RuntimeError):
    """A setup file does not declare the requested repository."""


class LayerSetup(Protocol):
    """Interface for intentionally extensible product layer setups."""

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
