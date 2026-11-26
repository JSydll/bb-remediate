from pathlib import Path


class GitClient:
    """Adapter for Git operations in selected workspaces."""

    def current_branch(self, workspace: Path) -> str:
        """Get the checked-out branch.

        Args:
            workspace: Repository workspace.

        Returns:
            Branch name.
        """

    def create_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Create a branch from a base reference.

        Args:
            workspace: Repository workspace.
            branch: New branch name.
            base: Starting reference.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def cherry_pick(self, workspace: Path, commit: str) -> bool:
        """Cherry-pick a commit.

        Args:
            workspace: Repository workspace.
            commit: Commit identifier.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def list_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List branches matching a prefix.

        Args:
            workspace: Repository workspace.
            prefix: Branch-name prefix.

        Returns:
            Matching branch names.
        """

    def synchronize_branch(
        self, workspace: Path, branch: str, upstream: str
    ) -> bool:
        """Synchronize a branch with its upstream.

        Args:
            workspace: Repository workspace.
            branch: Workflow branch.
            upstream: Upstream reference.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
