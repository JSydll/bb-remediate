from pathlib import Path


class PullRequestBackend:
    """Adapter for pull-request operations in a workspace."""

    def open_assessment_pr(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Open an assessment pull request.

        Args:
            workspace: Repository workspace.
            source_branch: Proposal branch.
            target_branch: Target branch.
            title: Pull request title.
            body: Pull request description.

        Returns:
            Pull request identifier.
        """

    def open_patch_pr(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Open a patch pull request.

        Args:
            workspace: Repository workspace.
            source_branch: Patch branch.
            target_branch: Target branch.
            title: Pull request title.
            body: Pull request description.

        Returns:
            Pull request identifier.
        """

    def list_open_patch_prs(self, workspace: Path) -> list[str]:
        """List open patch pull requests.

        Args:
            workspace: Repository workspace.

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
