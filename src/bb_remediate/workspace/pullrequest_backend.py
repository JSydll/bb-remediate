from pathlib import Path


class PullRequestBackend:
    """Adapter for pull-request operations in a workspace."""

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Open an pull request.

        Args:
            workspace: Repository workspace.
            source_branch: Proposal branch.
            target_branch: Target branch.
            title: Pull request title.
            body: Pull request description.

        Returns:
            Pull request identifier.
        """

    def list_open(self, workspace: Path, source_branch_prefix: str) -> list[str]:
        """List open patch pull requests for a subset of source branches.

        Args:
            workspace: Repository workspace.
            source_branch_prefix: Prefix to identify the pull requests by their source branches.

        Returns:
            Open pull request identifiers.
        """

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Check whether a pull request is merged.

        Args:
            workspace: Repository workspace.
            pull_request: Pull request identifier.

        Returns:
            ``True`` if merged, otherwise ``False``.
        """
