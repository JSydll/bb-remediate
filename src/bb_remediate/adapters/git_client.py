"""Provide Git operations for remediation workspace repositories.

This module contains a small Git adapter used to create branches, commit
changes, synchronize staging, and inspect repository state in selected
workspaces.
"""

import logging
import re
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
            "--ignore-submodules=none",
            "-z",
        )
        if result.returncode != 0:
            return False
        expected = {str(path) for path in paths}
        changed = {entry[3:] for entry in result.stdout.split("\0") if len(entry) > 3}
        return changed <= expected

    def has_only_changes(self, workspace: Path, paths: list[Path]) -> bool:
        """Check that all worktree and index changes are among selected paths.

        Args:
            workspace: Repository worktree.
            paths: Repository-relative paths allowed to have changes.

        Returns:
            Whether the status contains no other changes.
        """
        return self._has_only_paths(workspace, paths)

    def is_index_clean(self, workspace: Path) -> bool:
        """Return whether the index matches HEAD, including submodule entries."""
        return self._succeeded(
            workspace, ("diff", "--cached", "--quiet", "--ignore-submodules=none")
        )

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

    def repository_root(self, path: Path) -> Path:
        """Return the root of the Git worktree containing ``path``.

        Args:
            path: Directory inside a Git worktree.

        Returns:
            Resolved worktree root.

        Raises:
            RuntimeError: If Git cannot identify a worktree.
        """
        result = self._run(path, "rev-parse", "--show-toplevel")
        if result.returncode:
            raise RuntimeError(f"Unable to identify Git worktree for {path}")
        return Path(result.stdout.strip()).resolve()

    def resolve_commit(self, workspace: Path, revision: str) -> str:
        """Resolve a revision to a full commit object ID.

        Args:
            workspace: Repository worktree.
            revision: Git revision to resolve.

        Returns:
            Full commit object ID.

        Raises:
            RuntimeError: If the revision is not an available commit.
        """
        result = self._run(
            workspace,
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{revision}^{{commit}}",
            log_failure=False,
        )
        if result.returncode:
            raise RuntimeError(f"Unable to resolve revision in {workspace}")
        return result.stdout.strip()

    def is_tracked(self, workspace: Path, path: Path) -> bool:
        """Check whether a repository-relative file is tracked by Git.

        Args:
            workspace: Repository worktree.
            path: Repository-relative file path.

        Returns:
            Whether the file has an index entry.
        """
        result = self._run(
            workspace, "ls-files", "-z", "--", str(path), log_failure=False
        )
        return result.returncode == 0 and str(path) in result.stdout.split("\0")

    def submodule_revision(self, workspace: Path, path: Path, *, staged: bool) -> str:
        """Read the exact gitlink revision at a repository-relative path.

        Args:
            workspace: Superproject worktree.
            path: Relative path to the submodule.
            staged: Read the index rather than the committed tree.

        Returns:
            Full gitlink object ID.

        Raises:
            RuntimeError: If the path is not a single, unconflicted gitlink.
        """
        args = (
            ("ls-files", "--stage", "-z", "--", str(path))
            if staged
            else ("ls-tree", "-z", "HEAD", "--", str(path))
        )
        result = self._run(workspace, *args)
        records = result.stdout.split("\0")
        records = [record for record in records if record]
        if result.returncode or len(records) != 1 or "\t" not in records[0]:
            raise RuntimeError(f"Unable to read submodule gitlink {path}")
        metadata, name = records[0].split("\t", 1)
        fields = metadata.split()
        if (
            name != str(path)
            or len(fields) != 3
            or fields[0] != "160000"
            or (staged and fields[2] != "0")
            or (not staged and fields[1] != "commit")
        ):
            raise RuntimeError(f"Invalid or conflicted submodule gitlink {path}")
        return fields[1] if staged else fields[2]

    def has_submodule_definition(self, workspace: Path, path: Path) -> bool:
        """Check that ``.gitmodules`` uniquely declares a path and URL.

        Args:
            workspace: Superproject worktree.
            path: Repository-relative submodule path.

        Returns:
            Whether exactly one declaration identifies the path and has a URL.
        """
        try:
            self.submodule_url(workspace, path)
        except RuntimeError:
            return False
        return True

    def submodule_url(self, workspace: Path, path: Path) -> str:
        """Return the unique URL declared for a submodule path.

        Args:
            workspace: Superproject worktree.
            path: Repository-relative submodule path.

        Returns:
            URL exactly as declared in ``.gitmodules``.

        Raises:
            RuntimeError: If the declaration is missing or ambiguous.
        """
        result = self._run(
            workspace,
            "config",
            "--null",
            "--file",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.path$",
            log_failure=False,
        )
        if result.returncode:
            raise RuntimeError(f"No submodule definition for {path}")
        names = []
        for record in result.stdout.split("\0"):
            key, separator, value = record.partition("\n")
            if separator and value == str(path):
                names.append(key.removesuffix(".path"))
        if len(names) != 1:
            raise RuntimeError(f"Ambiguous submodule definition for {path}")
        url = self._run(
            workspace,
            "config",
            "--null",
            "--file",
            ".gitmodules",
            "--get-all",
            f"{names[0]}.url",
            log_failure=False,
        )
        urls = [value for value in url.stdout.split("\0") if value]
        if url.returncode or len(urls) != 1:
            raise RuntimeError(f"No unique submodule URL for {path}")
        return urls[0]

    def stage_submodule(self, workspace: Path, path: Path) -> None:
        """Stage a submodule gitlink without staging unrelated paths.

        Args:
            workspace: Superproject worktree.
            path: Repository-relative submodule path.

        Raises:
            RuntimeError: If staging fails.
        """
        if not self._succeeded(workspace, ("add", "--", str(path))):
            raise RuntimeError(f"Unable to stage submodule gitlink {path}")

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
            "--ignore-submodules=none",
            env=env,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to inspect workspace {workspace}: {result.stderr.strip()}"
            )
        return not result.stdout.strip()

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

    def commit_changed_paths(self, workspace: Path, commit: str) -> list[Path]:
        """Return the changed paths of a single-parent commit.

        Args:
            workspace: Repository containing the commit.
            commit: Full commit object ID.

        Returns:
            Changed repository-relative paths, including both sides of renames.

        Raises:
            RuntimeError: If the commit cannot be inspected or is a merge.
        """
        parents = self._run(
            workspace, "rev-list", "--parents", "-n", "1", commit, log_failure=False
        )
        if parents.returncode or len(parents.stdout.split()) != 2:
            raise RuntimeError("Expected an existing single-parent layer commit")
        changes = self._run(
            workspace,
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-r",
            "--no-renames",
            "-z",
            f"{commit}^",
            commit,
            "--",
            log_failure=False,
        )
        if changes.returncode:
            raise RuntimeError("Unable to inspect layer commit paths")
        return [Path(path) for path in changes.stdout.split("\0") if path]

    def cherry_pick_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Cherry-pick every linear commit on a branch since its base.

        Args:
            workspace: Clean destination worktree.
            branch: Task branch to collect.
            base: Branch from which the task branch diverged.

        Returns:
            Whether all task commits were collected. Conflicts may leave a
            cherry-pick in progress for manual resolution.
        """
        if not self.is_clean(workspace):
            self.logger.warning("Cannot collect into dirty workspace %s", workspace)
            return False
        common = self._run(workspace, "merge-base", branch, base, log_failure=False)
        if common.returncode or not common.stdout.strip():
            self.logger.warning("Cannot find task branch base in %s", workspace)
            return False
        history = self._run(
            workspace,
            "rev-list",
            "--reverse",
            "--topo-order",
            "--parents",
            f"{common.stdout.strip()}..{branch}",
            log_failure=False,
        )
        if history.returncode:
            self.logger.warning("Cannot inspect task branch history in %s", workspace)
            return False
        commits = [line.split() for line in history.stdout.splitlines()]
        if any(len(fields) != 2 for fields in commits):
            self.logger.warning(
                "Cannot collect merge commits from task branch %s", branch
            )
            return False
        if not commits:
            return True
        return self._succeeded(
            workspace, ("cherry-pick", *(fields[0] for fields in commits))
        )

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

    def push_branch(self, workspace: Path, branch: str) -> bool:
        """Push a local branch to the matching branch on ``origin``.

        Args:
            workspace: Repository path containing the local branch.
            branch: Local branch name to push.

        Returns:
            ``True`` if the branch was pushed successfully.
        """
        return self._succeeded(
            workspace,
            ("push", "origin", f"{branch}:refs/heads/{branch}"),
        )

    def origin_matches(self, workspace: Path, expected_url: str) -> bool:
        """Check that the only fetch and push URLs match the setup URL.

        Args:
            workspace: Layer repository worktree.
            expected_url: URL declared in the product setup.

        Returns:
            Whether both effective origin URLs match exactly.
        """
        push = self._run(
            workspace,
            "remote",
            "get-url",
            "--push",
            "--all",
            "origin",
            log_failure=False,
        )
        return (
            self.origin_fetch_matches(workspace, expected_url)
            and push.returncode == 0
            and push.stdout.splitlines() == [expected_url]
        )

    def origin_fetch_matches(self, workspace: Path, expected_url: str) -> bool:
        """Check that the only origin fetch URL matches the setup URL.

        Args:
            workspace: Layer repository worktree.
            expected_url: URL declared in the product setup.

        Returns:
            Whether the effective origin fetch URL matches exactly.
        """
        fetch = self._run(
            workspace, "remote", "get-url", "--all", "origin", log_failure=False
        )
        return fetch.returncode == 0 and fetch.stdout.splitlines() == [expected_url]

    def advertised_ref(
        self, workspace: Path, expected_url: str, commit: str
    ) -> str | None:
        """Find a remote branch or tag whose advertised tip is a commit.

        Args:
            workspace: Layer repository worktree.
            expected_url: URL declared in the product setup.
            commit: Full target commit object ID.

        Returns:
            An advertised ref to fetch, or ``None`` if no ref names the commit.

        Raises:
            RuntimeError: If the origin or its advertised refs cannot be read.
        """
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
            raise RuntimeError("Layer target must be a full Git object ID")
        if not self.origin_fetch_matches(workspace, expected_url):
            raise RuntimeError("Layer origin does not match the product setup")
        result = self._run(
            workspace, "ls-remote", "--heads", "--tags", "origin", log_failure=False
        )
        if result.returncode:
            raise RuntimeError("Unable to inspect layer remote refs")
        for line in result.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) == 2 and fields[0] == commit:
                ref = fields[1].removesuffix("^{}")
                if ref.startswith(("refs/heads/", "refs/tags/")):
                    return ref
        return None

    def fetch_ref(self, workspace: Path, ref: str) -> None:
        """Fetch an advertised branch or tag without changing local refs.

        Args:
            workspace: Layer repository worktree.
            ref: Full branch or tag ref returned by ``advertised_ref``.

        Raises:
            RuntimeError: If the ref is invalid or cannot be fetched.
        """
        valid = self._run(workspace, "check-ref-format", ref, log_failure=False)
        if valid.returncode or not ref.startswith(("refs/heads/", "refs/tags/")):
            raise RuntimeError("Invalid layer remote ref")
        result = self._run(
            workspace,
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            "origin",
            ref,
            log_failure=False,
        )
        if result.returncode:
            raise RuntimeError("Unable to fetch layer remote ref")

    def checkout_detached(self, workspace: Path, commit: str) -> None:
        """Check out a commit without changing a branch.

        Args:
            workspace: Layer repository worktree.
            commit: Full commit object ID.

        Raises:
            RuntimeError: If the worktree is dirty or checkout fails.
        """
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit):
            raise RuntimeError("Layer target must be a full Git object ID")
        if not self.is_clean(workspace):
            raise RuntimeError("Layer worktree must be clean before checkout")
        if not self._succeeded(workspace, ("switch", "--detach", commit)):
            raise RuntimeError("Unable to check out layer revision")

    def publish_new_branch(
        self, workspace: Path, branch: str, expected_url: str
    ) -> str:
        """Publish the current commit to a previously absent origin branch.

        Args:
            workspace: Layer repository worktree.
            branch: Current local branch and remote branch to create.
            expected_url: URL declared in the product setup.

        Returns:
            Full object ID confirmed at the new remote branch.

        Raises:
            RuntimeError: If the origin, branch, publication or verification fails.
        """
        valid = self._run(
            workspace, "check-ref-format", "--branch", branch, log_failure=False
        )
        if valid.returncode or valid.stdout.strip() != branch:
            raise RuntimeError("Invalid layer branch name")
        if self.current_branch(workspace) != branch or not self.is_clean(workspace):
            raise RuntimeError("Layer branch is not checked out and clean")
        if not self.origin_matches(workspace, expected_url):
            raise RuntimeError("Layer origin does not match the product setup")
        commit = self.head_commit(workspace)
        ref = f"refs/heads/{branch}"
        result = self._run(
            workspace,
            "push",
            "--no-follow-tags",
            f"--force-with-lease={ref}:",
            "origin",
            f"HEAD:{ref}",
            log_failure=False,
        )
        if result.returncode:
            raise RuntimeError("Unable to publish new layer branch")
        remote = self._run(
            workspace, "ls-remote", "--heads", "origin", ref, log_failure=False
        )
        if remote.returncode or remote.stdout.strip() != f"{commit}\t{ref}":
            raise RuntimeError("Unable to verify published layer branch")
        return commit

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
