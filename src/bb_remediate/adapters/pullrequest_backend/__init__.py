from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


class PullRequestBackendType(str, Enum):
    """Supported pull-request backend implementations."""

    GITHUB = "github"

    def __str__(self) -> str:
        """Return the configuration value."""
        return self.value


@runtime_checkable
class PullRequestBackend(Protocol):
    """Adapter for pull-request operations in a workspace."""

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Open a pull request.

        Args:
            workspace: Repository workspace.
            source_branch: Proposal branch.
            target_branch: Target branch.
            title: Pull request title.
            body: Pull request description.

        Returns:
            Pull request identifier.
        """
        ...

    def list_open(
        self,
        workspace: Path,
        source_branch_prefix: str,
    ) -> dict[str, str]:
        """List open patch pull requests for a subset of source branches.

        Args:
            workspace: Repository workspace.
            source_branch_prefix: Prefix to identify the pull requests by their source branches.

        Returns:
            Open pull request identifiers mapped to their source branch names.
        """
        ...

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Check whether a pull request is merged.

        Args:
            workspace: Repository workspace.
            pull_request: Pull request identifier.

        Returns:
            ``True`` if merged, otherwise ``False``.
        """
        ...

    def list_all(
        self, workspace: Path, source_branch_prefix: str
    ) -> dict[str, tuple[str, str]]:
        """List PR identifiers mapped to branches and states, newest first."""
        ...


def create_pullrequest_backend(config: WorkflowConfig) -> PullRequestBackend:
    """Create the pullrequest backend selected by workflow configuration.

    Args:
        config: Workflow settings containing the backend name.

    Returns:
        The configured pullrequest backend adapter.

    Raises:
        ValueError: If the selected backend name is unsupported.
    """
    from bb_remediate.adapters.pullrequest_backend.github import GitHubBackend

    if config.pullrequest_backend == PullRequestBackendType.GITHUB:
        return GitHubBackend()
    raise ValueError(
        f"Unsupported pullrequest backend {config.pullrequest_backend!r}; choose 'github'"
    )
