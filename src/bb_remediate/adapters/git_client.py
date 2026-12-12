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

    def __init__(self) -> None:
        """Initialize the Git operations adapter and its instance logger."""
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def _run(
        self,
        workspace: Path,
        *args: str,
        log_failure: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["git", *args],
            cwd=workspace,
            env=env,
            capture_output=True,
            text=True,
            check=False,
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

    def head_commit_at_ref(self, workspace: Path, reference: str) -> str:
        """Resolve a Git reference to its commit hash.

        Args:
            workspace: Repository path to inspect.
            reference: Branch, tag, or commit to resolve.

        Returns:
            The full hash of the referenced commit.

        Raises:
            RuntimeError: If the reference cannot be resolved to a commit.
        """
        result = self._run(
            workspace, "rev-parse", "--verify", f"{reference}^{{commit}}"
        )
        if result.returncode != 0:
            raise RuntimeError(f"Unable to resolve Git reference {reference}")
        return result.stdout.strip()

    def discard_changes(self, workspace: Path) -> bool:
        """Discard tracked changes and untracked files.

        Ignored files and nested repositories are not removed. Cannot re-establish
        a clean state from previously committed, yet irregular changes.

        Args:
            workspace: Dedicated workspace.

        Returns:
            ``True`` if the workspace was cleaned.
        """
        result = self._run(
            workspace, "ls-files", "--others", "--exclude-standard", "-z"
        )
        if result.returncode != 0:
            return False
        paths = [path for path in result.stdout.split("\0") if path]
        if any(path.endswith("/") for path in paths):
            self.logger.error("Cannot discard nested repository in %s", workspace)
            return False
        if not self._succeeded(
            workspace, ("restore", "--source=HEAD", "--staged", "--worktree", "--", ".")
        ):
            return False
        for path in paths:
            if not self._succeeded(
                workspace, ("--literal-pathspecs", "clean", "-f", "--", path)
            ):
                return False
        return self.is_clean(workspace)

    def checkout_detached(self, workspace: Path, reference: str) -> bool:
        """Check out a reference without attaching a branch.

        Args:
            workspace: Clean repository workspace.
            reference: Commit or reference to check out.

        Returns:
            ``True`` if the checkout succeeded.
        """
        return self.is_clean(workspace) and self._succeeded(
            workspace, ("switch", "--detach", reference)
        )

    def delete_abandoned_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a local branch even if it contains unmerged commits.

        Args:
            workspace: Repository containing the branch.
            branch: Verified unpublished branch.

        Returns:
            ``True`` if the branch was deleted.
        """
        return self._succeeded(workspace, ("branch", "--delete", "--force", branch))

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

    def remote_branch_exists(self, workspace: Path, branch: str) -> bool:
        """Check whether a branch exists on ``origin``.

        Args:
            workspace: Repository path in which to inspect the remote.
            branch: Remote branch name to check.

        Returns:
            ``True`` if the remote branch exists.

        Raises:
            RuntimeError: If Git cannot inspect the remote.
        """
        result = self._run(
            workspace, "ls-remote", "--heads", "origin", f"refs/heads/{branch}"
        )
        if result.returncode != 0:
            raise RuntimeError(f"Unable to check remote branch {branch}")
        return bool(result.stdout.strip())

    def checkout_remote_branch(self, workspace: Path, branch: str) -> bool:
        """Create and check out a tracking branch for a fetched remote branch.

        Args:
            workspace: Repository path in which to create the branch.
            branch: Name of the local and remote branch.

        Returns:
            ``True`` if the tracking branch was created and checked out.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        return self.is_clean(workspace) and self._succeeded(
            workspace, ("switch", "--track", "--create", branch, f"origin/{branch}")
        )

    def rebase_branch(self, workspace: Path, upstream: str) -> bool:
        """Rebase the current branch, attempting to abort on failure.

        Args:
            workspace: Repository path in which to rebase.
            upstream: Reference onto which to rebase.

        Returns:
            ``True`` if the rebase succeeded; ``False`` if the workspace is
            dirty or the rebase failed.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        if not self.is_clean(workspace):
            return False
        if self._succeeded(workspace, ("rebase", upstream)):
            return True
        if not self._succeeded(workspace, ("rebase", "--abort")):
            self.logger.error("Unable to abort failed rebase in %s", workspace)
        return False

    def merge_branch(self, workspace: Path, reference: str) -> bool:
        """Merge a reference into the current branch, attempting to abort on failure.

        Args:
            workspace: Repository path in which to merge.
            reference: Branch or commit to merge.

        Returns:
            ``True`` if the merge succeeded; ``False`` if the workspace is
            dirty or the merge failed.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        if not self.is_clean(workspace):
            return False
        if self._succeeded(workspace, ("merge", "--no-ff", "--no-edit", reference)):
            return True
        if not self._succeeded(workspace, ("merge", "--abort")):
            self.logger.error("Unable to abort failed merge in %s", workspace)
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
        self, workspace: Path, branch: str, *, expected_remote_head: str | None = None
    ) -> bool:
        """Push a local branch to the matching branch on ``origin``.

        Args:
            workspace: Repository path containing the local branch.
            branch: Local branch name to push.
            expected_remote_head: Required remote commit when pushing a rebase.

        Returns:
            ``True`` if the branch was pushed successfully.
        """
        args = ["push"]
        if expected_remote_head is not None:
            if not expected_remote_head:
                self.logger.error("Cannot force-push without an expected remote head")
                return False
            args.append(
                f"--force-with-lease=refs/heads/{branch}:{expected_remote_head}"
            )
        args.extend(("origin", f"{branch}:refs/heads/{branch}"))
        return self._succeeded(workspace, tuple(args))

    def push_new_branch(self, workspace: Path, branch: str) -> bool:
        """Publish a branch only if it does not already exist remotely.

        Args:
            workspace: Repository containing the branch.
            branch: Branch name to publish.

        Returns:
            ``True`` if the remote branch was created.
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
        """List authoritative remote branches matching a prefix."""
        result = self._run(
            workspace, "ls-remote", "--heads", "origin", f"refs/heads/{prefix}*"
        )
        if result.returncode != 0:
            raise RuntimeError(f"Unable to list remote branches with prefix {prefix}")
        branches = []
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2 or not parts[1].startswith(f"refs/heads/{prefix}"):
                raise RuntimeError(f"Invalid remote branch listing: {line}")
            branches.append(parts[1].removeprefix("refs/heads/"))
        return sorted(branches)

    def list_changed_files(
        self, workspace: Path, base: str, reference: str
    ) -> list[Path]:
        """List paths changed on a branch since its merge base with ``base``."""
        result = self._run(
            workspace, "diff", "--name-only", "-z", f"{base}...{reference}", "--"
        )
        if result.returncode != 0:
            raise RuntimeError(f"Unable to compare {reference} with {base}")
        return [Path(path) for path in result.stdout.split("\0") if path]

    def get_merge_base(self, workspace: Path, first: str, second: str) -> str:
        """Return the common ancestor of two Git references."""
        result = self._run(workspace, "merge-base", first, second)
        if result.returncode != 0:
            raise RuntimeError(f"Unable to find merge base of {first} and {second}")
        return result.stdout.strip()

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
