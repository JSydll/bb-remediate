"""Provide Git operations for remediation workspace repositories.

This module contains a small Git adapter used to create branches, commit
changes, synchronize staging, and inspect repository state in selected
workspaces.
"""

import logging
import subprocess
from collections.abc import Mapping
from pathlib import Path


class GitClient:
    """Execute Git operations in selected workspace repositories.

    Methods use the Git command line and return success status where practical,
    while surfacing unavailable references and invalid workspace state as
    exceptions.
    """

    def __init__(self, timeout_seconds: float = 300.0) -> None:
        """Initialize the Git adapter with a bounded command timeout."""
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")
        if timeout_seconds <= 0:
            raise ValueError("Git command timeout must be positive")
        self.timeout_seconds = timeout_seconds

    def _run(
        self,
        workspace: Path,
        *args: str,
        log_failure: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        command = ["git", *args]
        try:
            result = subprocess.run(
                command,
                cwd=workspace,
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout_seconds,
            )
        except subprocess.TimeoutExpired as error:
            result = subprocess.CompletedProcess(
                command,
                124,
                stdout=error.stdout or "",
                stderr=f"Git command timed out after {self.timeout_seconds:g}s",
            )
        if result.returncode != 0 and log_failure:
            self.logger.warning(
                "Git command failed in %s (git %s): %s",
                workspace,
                " ".join(args),
                result.stderr.strip(),
            )
        return result

    def _succeeded(
        self,
        workspace: Path,
        args: tuple[str, ...],
        *,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        return self._run(workspace, *args, env=env).returncode == 0

    def _has_only_paths(self, workspace: Path, paths: list[Path]) -> bool:
        result = self._run(
            workspace,
            "status",
            "--porcelain",
            "--untracked-files=all",
            "-z",
        )
        if result.returncode != 0:
            return False
        expected = {str(path) for path in paths}
        changed = {entry[3:] for entry in result.stdout.split("\0") if len(entry) > 3}
        return changed <= expected

    def current_branch(self, workspace: Path) -> str:
        """Get the checked-out branch.

        Args:
            workspace: Repository path to inspect.

        Returns:
            The name of the currently checked-out branch.

        Raises:
            RuntimeError: If the workspace is not on a named branch or Git
                cannot determine the current branch.
        """
        result = self._run(workspace, "branch", "--show-current")
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to read branch in {workspace}: {result.stderr.strip()}"
            )

        branch = result.stdout.strip()
        if not branch:
            raise RuntimeError(f"Workspace {workspace} is in detached HEAD state")
        return branch

    def head_commit(
        self,
        workspace: Path,
        *,
        env: Mapping[str, str] | None = None,
    ) -> str:
        """Get the commit hash currently checked out.

        Args:
            workspace: Repository path to inspect.
            env: Optional environment for the Git command.

        Returns:
            The full hash of the current commit.

        Raises:
            RuntimeError: If Git cannot determine the current commit.
        """
        result = self._run(workspace, "rev-parse", "--verify", "HEAD", env=env)
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to inspect Git history in {workspace}: {result.stderr.strip()}"
            )
        return result.stdout.strip()

    def head_commit_at_ref(self, workspace: Path, reference: str) -> str:
        """Return the commit hash identified by a Git reference.

        Args:
            workspace: Repository path to inspect.
            reference: Branch, tag, or commit to resolve.

        Returns:
            The full commit hash.

        Raises:
            RuntimeError: If the reference cannot be resolved.
        """
        result = self._run(
            workspace, "rev-parse", "--verify", f"{reference}^{{commit}}"
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to resolve Git reference {reference} in {workspace}: "
                f"{result.stderr.strip()}"
            )
        return result.stdout.strip()

    def is_clean(
        self,
        workspace: Path,
        *,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        """Return whether the worktree and index have no changes.

        Args:
            workspace: Repository path to inspect.
            env: Optional environment for the Git command.

        Returns:
            ``True`` if the worktree and index are unchanged.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        result = self._run(
            workspace,
            "status",
            "--porcelain",
            "--untracked-files=all",
            env=env,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to inspect workspace {workspace}: {result.stderr.strip()}"
            )
        return not result.stdout.strip()

    def add_review_worktree(self, workspace: Path, path: Path, base: str) -> bool:
        """Create an isolated detached worktree for an assessment review.

        Args:
            workspace: Existing repository.
            path: New worktree location.
            base: Commit to check out.

        Returns:
            Whether the worktree was created.
        """
        return self._succeeded(
            workspace, ("worktree", "add", "--detach", str(path), base)
        )

    def remove_review_worktree(self, workspace: Path, path: Path) -> bool:
        """Remove a clean review worktree without discarding changes.

        Args:
            workspace: Existing repository.
            path: Worktree to remove.

        Returns:
            Whether the worktree was safely removed.
        """
        status = self._run(
            path, "status", "--porcelain", "--untracked-files=all", "--ignored=matching"
        )
        if status.returncode != 0 or status.stdout.strip():
            return False
        return self._succeeded(workspace, ("worktree", "remove", str(path)))

    def create_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Create and check out a branch from a base reference.

        Args:
            workspace: Repository path in which to create the branch.
            branch: Name of the branch to create and check out.
            base: Existing branch or reference from which to create it.

        Returns:
            ``True`` if the branch was created successfully.
        """
        if not self.is_clean(workspace):
            self.logger.warning(
                "Cannot create branch %s in dirty workspace %s",
                branch,
                workspace,
            )
            return False
        return self._succeeded(
            workspace,
            ("switch", "--create", branch, base),
        )

    def checkout_branch(self, workspace: Path, branch: str) -> bool:
        """Check out an existing branch without discarding local changes.

        Args:
            workspace: Repository path in which to switch branches.
            branch: Name of the existing branch to check out.

        Returns:
            ``True`` if the branch was checked out successfully.
        """
        if not self.is_clean(workspace):
            self.logger.warning(
                "Cannot check out branch %s in dirty workspace %s",
                branch,
                workspace,
            )
            return False
        return self._succeeded(workspace, ("switch", branch))

    def checkout_remote_branch(self, workspace: Path, branch: str) -> bool:
        """Create a local tracking branch for an already fetched remote ref."""
        if not self.is_clean(workspace):
            return False
        return self._succeeded(
            workspace,
            ("switch", "--track", "--create", branch, f"origin/{branch}"),
        )

    def rebase_branch(self, workspace: Path, upstream: str) -> bool:
        """Rebase the checked-out branch and abort if conflicts occur."""
        if not self.is_clean(workspace):
            return False
        if self._succeeded(workspace, ("rebase", upstream)):
            return True
        self._succeeded(workspace, ("rebase", "--abort"))
        return False

    def reset_branch(self, workspace: Path, reference: str) -> bool:
        """Reset the checked-out branch to a reference when the worktree is clean."""
        return self.is_clean(workspace) and self._succeeded(
            workspace, ("reset", "--hard", reference)
        )

    def remote_branch_exists(self, workspace: Path, branch: str) -> bool | None:
        """Check a remote branch, returning ``None`` when the remote is unavailable."""
        result = self._run(
            workspace,
            "ls-remote",
            "--heads",
            "origin",
            f"refs/heads/{branch}",
        )
        if result.returncode != 0:
            return None
        return bool(result.stdout.strip())

    def cherry_pick(self, workspace: Path, commit: str) -> bool:
        """Cherry-pick a commit or reference into the current branch.

        Args:
            workspace: Repository path in which to perform the cherry-pick.
            commit: Commit hash or reference to cherry-pick.

        Returns:
            ``True`` if the cherry-pick succeeded.
        """
        if not self.is_clean(workspace):
            self.logger.warning("Cannot cherry-pick into dirty workspace %s", workspace)
            return False
        return self._succeeded(workspace, ("cherry-pick", commit))

    def merge_branch(self, workspace: Path, branch: str) -> bool:
        """Merge a complete branch into the checked-out branch.

        A failed merge is aborted so the workspace is not left in a partially
        integrated state.

        Args:
            workspace: Repository path in which to merge.
            branch: Reference to merge.

        Returns:
            ``True`` if the merge succeeded, otherwise ``False``.
        """
        if not self.is_clean(workspace):
            self.logger.warning("Cannot merge into dirty workspace %s", workspace)
            return False
        if self._succeeded(workspace, ("merge", "--no-ff", "--no-edit", branch)):
            return True
        self._succeeded(workspace, ("merge", "--abort"))
        return False

    def commit_paths(
        self,
        workspace: Path,
        paths: list[Path],
        message: str,
    ) -> bool:
        """Commit selected paths while leaving unrelated changes untouched.

        Args:
            workspace: Repository path containing the changes.
            paths: Repository-relative or absolute paths to commit.
            message: Commit message to use.

        Returns:
            ``True`` if the commit was created or no selected staged changes
            remained.
        """
        has_unrelated_changes = not self.is_clean(
            workspace
        ) and not self._has_only_paths(workspace, paths)
        if not paths or has_unrelated_changes:
            self.logger.warning(
                "Cannot commit selected paths in dirty workspace %s",
                workspace,
            )
            return False

        add_result = self._run(
            workspace,
            "add",
            "--",
            *(str(path) for path in paths),
        )
        if add_result.returncode != 0:
            return False

        staged = self._run(
            workspace,
            "diff",
            "--cached",
            "--quiet",
            log_failure=False,
        )
        if staged.returncode == 0:
            return True
        if staged.returncode != 1:
            self.logger.warning(
                "Unable to inspect staged changes in %s: %s",
                workspace,
                staged.stderr.strip(),
            )
            return False
        return self._succeeded(workspace, ("commit", "-m", message))

    def commit_all(
        self,
        workspace: Path,
        message: str,
        *,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        """Commit all task changes, preserving a clean workspace as a no-op.

        Args:
            workspace: Repository path containing the changes.
            message: Commit message to use.
            env: Optional environment for Git commands.

        Returns:
            ``True`` if the commit succeeded or no changes required committing.
        """
        if self.is_clean(workspace, env=env):
            return True
        if self._run(workspace, "add", "--all", env=env).returncode != 0:
            return False
        staged = self._run(
            workspace,
            "diff",
            "--cached",
            "--quiet",
            log_failure=False,
            env=env,
        )
        if staged.returncode == 0:
            return True
        if staged.returncode != 1:
            self.logger.warning(
                "Unable to inspect staged changes in %s: %s",
                workspace,
                staged.stderr.strip(),
            )
            return False
        return self._succeeded(workspace, ("commit", "-m", message), env=env)

    def push_branch(
        self,
        workspace: Path,
        branch: str,
        *,
        force_with_lease: bool = False,
        expected_remote_head: str | None = None,
    ) -> bool:
        """Push a local branch to the matching branch on ``origin``.

        Args:
            workspace: Repository path containing the local branch.
            branch: Local branch name to push.
            force_with_lease: Safely update a remote branch after rebasing.
            expected_remote_head: Exact remote commit required for a forced update.

        Returns:
            ``True`` if the branch was pushed successfully.
        """
        args = ["push"]
        if expected_remote_head is not None:
            if not expected_remote_head:
                return False
            args.append(f"--force-with-lease=refs/heads/{branch}:{expected_remote_head}")
        elif force_with_lease:
            args.append("--force-with-lease")
        args.extend(("origin", f"{branch}:refs/heads/{branch}"))
        return self._succeeded(workspace, tuple(args))

    def push_new_branch(self, workspace: Path, branch: str) -> bool:
        """Create a remote branch only if it does not already exist.

        Args:
            workspace: Repository containing the local branch.
            branch: Branch name to publish.

        Returns:
            Whether the absent remote branch was created.
        """
        return self._succeeded(
            workspace,
            (
                "push",
                f"--force-with-lease=refs/heads/{branch}:",
                "origin",
                f"{branch}:refs/heads/{branch}",
            ),
        )

    def fetch_branch(self, workspace: Path, branch: str) -> bool:
        """Fetch one remote branch into its ``origin/<branch>`` tracking ref.

        Args:
            workspace: Repository path in which to fetch the branch.
            branch: Remote branch name to fetch.

        Returns:
            ``True`` if the fetch succeeded.
        """
        return self._succeeded(
            workspace,
            (
                "fetch",
                "origin",
                f"+refs/heads/{branch}:refs/remotes/origin/{branch}",
            ),
        )

    def list_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List local branches matching a prefix.

        Args:
            workspace: Repository path to inspect.
            prefix: Prefix that branch names must match.

        Returns:
            Matching local branch names.

        Raises:
            RuntimeError: If Git cannot list the branches.
        """
        result = self._run(
            workspace,
            "for-each-ref",
            "--format=%(refname:short)",
            "refs/heads",
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to list branches in {workspace}: {result.stderr.strip()}"
            )
        return [
            branch for branch in result.stdout.splitlines() if branch.startswith(prefix)
        ]

    def list_remote_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List branches under ``origin`` matching a prefix.

        Args:
            workspace: Repository path to inspect.
            prefix: Prefix that branch names must match.

        Returns:
            Matching remote branch names without the ``origin/`` prefix.

        Raises:
            RuntimeError: If Git cannot list remote branches.
        """
        result = self._run(
            workspace,
            "for-each-ref",
            "--format=%(refname:strip=3)",
            "refs/remotes/origin",
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to list remote branches in {workspace}: "
                f"{result.stderr.strip()}"
            )
        return [
            branch
            for branch in result.stdout.splitlines()
            if branch.startswith(prefix) and branch != "HEAD"
        ]

    def list_files_at_ref(
        self,
        workspace: Path,
        reference: str,
        directory: Path,
    ) -> list[Path]:
        """List files beneath a directory in a Git reference.

        Args:
            workspace: Repository path to inspect.
            reference: Branch, tag, or commit to inspect.
            directory: Repository-relative directory to list.

        Returns:
            Repository-relative paths for files beneath ``directory``.

        Raises:
            RuntimeError: If Git cannot list files at the reference.
        """
        result = self._run(
            workspace,
            "ls-tree",
            "-r",
            "--name-only",
            reference,
            "--",
            directory.as_posix(),
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to list files at {reference}:{directory} in {workspace}: "
                f"{result.stderr.strip()}"
            )
        return [Path(path) for path in result.stdout.splitlines() if path]

    def read_file_at_ref(
        self,
        workspace: Path,
        reference: str,
        path: Path,
    ) -> str:
        """Read a text file from a Git reference without changing the worktree.

        Args:
            workspace: Repository path to inspect.
            reference: Branch, tag, or commit containing the file.
            path: Repository-relative path to the text file.

        Returns:
            The file contents decoded as text.

        Raises:
            RuntimeError: If Git cannot read the file at the reference.
        """
        result = self._run(workspace, "show", f"{reference}:{path.as_posix()}")
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to read {reference}:{path} in {workspace}: "
                f"{result.stderr.strip()}"
            )
        return result.stdout

    def is_merged(self, workspace: Path, branch: str, base: str) -> bool:
        """Return whether ``branch`` is an ancestor of ``base``.

        Args:
            workspace: Repository path containing both references.
            branch: Reference expected to be the ancestor.
            base: Reference expected to contain ``branch`` in its history.

        Returns:
            ``True`` if ``branch`` is merged into ``base``.

        Raises:
            RuntimeError: If a reference is unavailable or Git cannot compare
                the references.
        """
        for reference in (branch, base):
            result = self._run(
                workspace,
                "rev-parse",
                "--verify",
                f"{reference}^{{commit}}",
            )
            if result.returncode != 0:
                raise RuntimeError(
                    f"Git reference {reference} is unavailable in {workspace}"
                )

        result = self._run(
            workspace,
            "merge-base",
            "--is-ancestor",
            branch,
            base,
            log_failure=False,
        )
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        raise RuntimeError(
            f"Unable to compare {branch} with {base} in {workspace}: "
            f"{result.stderr.strip()}"
        )

    def delete_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a branch only when Git considers it safely merged.

        Args:
            workspace: Repository path containing the branch.
            branch: Local branch name to delete.

        Returns:
            ``True`` if the branch was deleted successfully.
        """
        return self._succeeded(workspace, ("branch", "--delete", branch))

    def delete_unpublished_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a clean local-only branch that has no authoritative remote ref."""
        if not self.is_clean(workspace) or self.current_branch(workspace) == branch:
            return False
        return self._succeeded(workspace, ("branch", "--delete", "--force", branch))

    def synchronize_branch(self, workspace: Path, branch: str, upstream: str) -> bool:
        """Recreate a branch at its upstream reference.

        The worktree must be clean. Existing commits on ``branch`` are
        intentionally discarded; this is used to reconstruct staging.

        Args:
            workspace: Repository path in which to recreate the branch.
            branch: Name of the branch to recreate.
            upstream: Branch or reference at which to start the recreated branch.

        Returns:
            ``True`` if the branch was synchronized successfully.
        """
        if not self.is_clean(workspace):
            self.logger.warning(
                "Cannot synchronize branch %s in dirty workspace %s",
                branch,
                workspace,
            )
            return False
        return self._succeeded(
            workspace,
            ("switch", "--force-create", branch, upstream),
        )
