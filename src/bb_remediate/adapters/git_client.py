"""Provide Git operations for remediation workspace repositories.

This module contains a small Git adapter used to create branches, commit
changes, synchronize staging, and inspect repository state in selected
workspaces.
"""

import logging
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, overload

from bb_remediate.diagnostics import skip_in_dry_run, summarize

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


COMMIT_FIELD_SEPARATOR = "\x1f"
COMMIT_RECORD_SEPARATOR = "\x1e"
COMMIT_LOG_FORMAT = (
    f"%H{COMMIT_FIELD_SEPARATOR}%s{COMMIT_FIELD_SEPARATOR}%b{COMMIT_RECORD_SEPARATOR}"
)


@dataclass(frozen=True)
class CommitInfo:
    """A commit returned by repository history searches."""

    oid: str
    subject: str
    body: str
    paths: tuple[Path, ...]


class GitClient:
    """Execute Git operations in selected workspace repositories.

    Methods use the Git command line and return success status where practical,
    while surfacing unavailable references and invalid workspace state as
    exceptions.
    """

    def __init__(
        self,
        config: "WorkflowConfig | None" = None,
        *,
        environment: Mapping[str, str] | None = None,
        command_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        """Initialize the Git operations adapter and its instance logger.

        Args:
            config: Workflow settings; their ``dry_run`` flag makes
                history-changing operations log instead of execute.
            environment: Optional fixed environment for all Git commands.
            command_runner: Replaceable command runner; defaults to
                :func:`subprocess.run`.
        """
        self.config = config
        self.environment = environment
        self.command_runner = command_runner or subprocess.run
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def _run(
        self,
        workspace: Path,
        *args: str,
        log_failure: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.logger.debug("git %s (cwd=%s)", " ".join(args), workspace)
        result = self.command_runner(
            ["git", *args],
            cwd=workspace,
            env=env if env is not None else self.environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.logger.debug(
            "git %s -> %d %s", args[0], result.returncode, summarize(result.stdout)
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

    def get_origin_url(self, workspace: Path) -> str:
        """Return the single configured origin fetch URL.

        Args:
            workspace: Repository to inspect.

        Returns:
            The unique origin URL.

        Raises:
            RuntimeError: If origin is missing or ambiguous.
        """
        urls = self._origin_urls(workspace)
        if urls is None or len(urls) != 1 or not urls[0]:
            raise RuntimeError(f"Expected one origin URL in {workspace}")
        return urls[0]

    def _origin_urls(self, workspace: Path, *, push: bool = False) -> list[str] | None:
        args = ["remote", "get-url"]
        if push:
            args.append("--push")
        args.extend(("--all", "origin"))
        result = self._run(workspace, *args, log_failure=False)
        return None if result.returncode else result.stdout.splitlines()

    def has_commit(self, workspace: Path, commit: str) -> bool:
        """Check whether a commit is available in the repository.

        Args:
            workspace: Repository to inspect.
            commit: Full commit ID to resolve.

        Returns:
            Whether the commit is available locally.

        Raises:
            RuntimeError: If Git cannot inspect the repository.
        """
        result = self._run(
            workspace,
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            f"{commit}^{{commit}}",
            log_failure=False,
        )
        if result.returncode == 0:
            return True
        if result.returncode == 1:
            return False
        raise RuntimeError(f"Unable to inspect Git commit in {workspace}")

    def same_commit_patch(self, workspace: Path, first: str, second: str) -> bool:
        """Compare two single-parent commits using Git's stable patch identity.

        Args:
            workspace: Repository containing both commits.
            first: First commit to compare.
            second: Second commit to compare.

        Returns:
            Whether the commits have the same nonempty patch identity.

        Raises:
            RuntimeError: If either commit or patch cannot be inspected.
        """
        identities = []
        for commit in (first, second):
            self.list_changed_files(workspace, commit)
            diff = self._run(
                workspace, "diff", "--binary", "--no-ext-diff", f"{commit}^", commit
            )
            if diff.returncode or not diff.stdout:
                raise RuntimeError(f"Unable to read commit patch {commit}")
            result = self.command_runner(
                ["git", "patch-id", "--stable"],
                cwd=workspace,
                input=diff.stdout,
                capture_output=True,
                text=True,
                check=False,
            )
            parts = result.stdout.split()
            if result.returncode or len(parts) != 2:
                raise RuntimeError(f"Unable to identify commit patch {commit}")
            identities.append(parts[0])
        return identities[0] == identities[1]

    def search_history(
        self,
        repo: Path,
        base: str,
        ref: str,
        *,
        paths: Sequence[Path] = (),
        grep: Sequence[str] = (),
        pickaxe: Sequence[str] = (),
        name_status: bool = False,
    ) -> list[CommitInfo]:
        """Search Git history from a pinned revision to a selected reference.

        Args:
            repo: Repository worktree to search.
            base: Pinned revision that starts the search range.
            ref: Branch or commit where the search ends.
            paths: Optional repository-relative pathspecs.
            grep: Optional commit-message regular expressions.
            pickaxe: Optional strings to find in added or removed diff content.
            name_status: Include renames and additions/removals in Git log filtering.

        Returns:
            Matching non-merge commits ordered from oldest to newest.

        Raises:
            RuntimeError: If Git cannot inspect the repository or history.
        """
        args = self._get_history_search_args(
            base,
            ref,
            paths=paths,
            grep=grep,
            pickaxe=pickaxe,
            name_status=name_status,
        )
        result = self._run(repo, *args)
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to search Git history in {repo}: {result.stderr.strip()}"
            )
        return self._parse_history_result(repo, result.stdout)

    def _get_history_search_args(
        self,
        base: str,
        ref: str,
        *,
        paths: Sequence[Path],
        grep: Sequence[str],
        pickaxe: Sequence[str],
        name_status: bool,
    ) -> tuple[str, ...]:
        """Build the Git log arguments for a history search."""
        args = [
            "log",
            "--reverse",
            "--no-merges",
            f"{base}..{ref}",
        ]
        if grep:
            args.extend(("-i", "-E"))
            args.extend(f"--grep={pattern}" for pattern in grep)
        for pattern in pickaxe:
            args.append(f"-S{pattern}")
        if name_status:
            args.extend(("-M", "--diff-filter=AR"))
        args.append(f"--format={COMMIT_LOG_FORMAT}")
        if paths:
            args.append("--")
            args.extend(path.as_posix() for path in paths)
        return tuple(args)

    def _parse_history_result(
        self,
        repo: Path,
        output: str,
    ) -> list[CommitInfo]:
        """Parse Git log records and attach changed paths."""
        commits = []
        for record in output.split(COMMIT_RECORD_SEPARATOR):
            if not record.strip():
                continue
            oid, subject, body = self._parse_commit_record(record)
            commits.append(
                CommitInfo(
                    oid=oid,
                    subject=subject,
                    body=body,
                    paths=self._changed_commit_paths(repo, oid),
                )
            )
        return commits

    @staticmethod
    def _parse_commit_record(record: str) -> tuple[str, str, str]:
        """Parse one formatted commit record."""
        fields = record.strip("\n").split(COMMIT_FIELD_SEPARATOR, 2)
        if len(fields) != 3:
            raise RuntimeError("Invalid Git history search output")
        return fields[0], fields[1], fields[2]

    def _changed_commit_paths(self, repo: Path, oid: str) -> tuple[Path, ...]:
        """Return the repository-relative paths changed by one commit."""
        changed = self._run(
            repo,
            "diff-tree",
            "--root",
            "--no-commit-id",
            "--name-only",
            "-r",
            "-M",
            oid,
            log_failure=False,
        )
        if changed.returncode != 0:
            raise RuntimeError(f"Unable to inspect changed paths for {oid}")
        return tuple(Path(path) for path in changed.stdout.splitlines() if path)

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

    def is_ignored(self, workspace: Path, path: Path) -> bool:
        """Check whether Git ignores a repository-relative path.

        Args:
            workspace: Repository worktree.
            path: Repository-relative path to check.

        Returns:
            Whether Git ignores the path.

        Raises:
            RuntimeError: If Git cannot check the path.
        """
        result = self._run(
            workspace, "check-ignore", "-q", "--", str(path), log_failure=False
        )
        if result.returncode not in (0, 1):
            raise RuntimeError(f"Unable to check whether {path} is ignored")
        return result.returncode == 0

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
            self.get_submodule_url(workspace, path)
        except RuntimeError:
            return False
        return True

    def get_submodule_url(self, workspace: Path, path: Path) -> str:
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

    def get_submodule_branch(self, workspace: Path, path: Path) -> str | None:
        """Return the optional branch declared for a submodule path.

        Args:
            workspace: Superproject worktree.
            path: Repository-relative submodule path.

        Returns:
            The unique declared branch, or ``None`` when no branch is declared.

        Raises:
            RuntimeError: If the submodule definition is missing or ambiguous.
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
        branch = self._run(
            workspace,
            "config",
            "--null",
            "--file",
            ".gitmodules",
            "--get-all",
            f"{names[0]}.branch",
            log_failure=False,
        )
        values = [value for value in branch.stdout.split("\0") if value]
        if branch.returncode:
            return None
        if len(values) != 1:
            raise RuntimeError(f"Ambiguous submodule branch for {path}")
        return values[0]

    @skip_in_dry_run()
    def update_path(
        self,
        workspace: Path,
        path: Path,
        action: Literal["add", "remove", "checkout-ours", "checkout-theirs"],
    ) -> bool:
        """Update one repository-relative path in the index or worktree.

        Args:
            workspace: Repository worktree.
            path: Repository-relative path to update.
            action: Supported index or conflict-resolution operation.

        Returns:
            Whether the update succeeded.
        """
        if action == "add":
            args = ("add", "--", path.as_posix())
        elif action == "remove":
            args = ("rm", "--", path.as_posix())
        else:
            side = action.removeprefix("checkout-")
            args = ("checkout", f"--{side}", "--", path.as_posix())
        return self._succeeded(workspace, args)

    def is_clean(
        self,
        workspace: Path,
        *,
        allowed_paths: list[Path] | None = None,
        require_clean_index: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        """Check cleanliness, optionally allowing paths and requiring a clean index.

        Args:
            workspace: Repository path to inspect.
            allowed_paths: Repository-relative paths that may have changes.
                If omitted, any change makes the worktree unclean.
            require_clean_index: Whether to reject staged changes, including at
                allowed paths.
            env: Optional environment for the Git command.

        Returns:
            Whether there are no unexpected changes and, when requested, the
            index has no staged changes.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        result = self._run(
            workspace,
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignore-submodules=none",
            "-z",
            env=env,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to inspect workspace {workspace}: {result.stderr.strip()}"
            )
        entries = [entry for entry in result.stdout.split("\0") if len(entry) > 3]
        if require_clean_index and any(entry[0] not in {" ", "?"} for entry in entries):
            return False
        changed = {entry[3:] for entry in entries}
        if allowed_paths is None:
            return not changed
        return changed <= {str(path) for path in allowed_paths}

    def read_output(
        self,
        workspace: Path,
        action: Literal["status", "diff", "log"],
        *,
        limit: int = 10,
    ) -> str:
        """Return bounded output for a read-only worktree inspection.

        Args:
            workspace: Repository worktree to inspect.
            action: Bounded inspection to run.
            limit: Maximum commit count for log output.

        Returns:
            Command output.

        Raises:
            RuntimeError: If Git cannot perform the inspection.
        """
        if action == "status":
            args = ("status", "--porcelain=v1")
        elif action == "diff":
            args = ("diff", "--no-ext-diff", "--no-textconv")
        else:
            args = ("log", "--no-ext-diff", "-n", str(limit), "--oneline")
        result = self._run(workspace, *args)
        if result.returncode:
            raise RuntimeError(f"Unable to inspect {action} in {workspace}")
        return result.stdout

    def cherry_pick_control(
        self,
        workspace: Path,
        action: Literal["continue", "abort", "skip"],
    ) -> bool:
        """Control an active cherry-pick sequencer.

        Args:
            workspace: Repository worktree.
            action: Sequencer action to run.

        Returns:
            Whether the action succeeded.
        """
        return self._succeeded(workspace, ("cherry-pick", f"--{action}"))

    def git_path(self, workspace: Path, name: str) -> Path | None:
        """Resolve a repository-internal path through Git.

        Args:
            workspace: Repository worktree.
            name: Git path relative to the repository's Git directory.

        Returns:
            Resolved path, or ``None`` when Git cannot resolve it.
        """
        result = self._run(
            workspace,
            "rev-parse",
            "--git-path",
            name,
            log_failure=False,
        )
        value = result.stdout.strip()
        if result.returncode or not value:
            return None
        path = Path(value)
        if not path.is_absolute():
            path = workspace / path
        return path.resolve()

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
            workspace,
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{reference}^{{commit}}",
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

    @skip_in_dry_run()
    def delete_abandoned_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a local branch even if it contains unmerged commits.

        Args:
            workspace: Repository containing the branch.
            branch: Verified unpublished branch.

        Returns:
            ``True`` if the branch was deleted.
        """
        return self._succeeded(workspace, ("branch", "--delete", "--force", branch))

    @skip_in_dry_run()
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

    @skip_in_dry_run()
    def cherry_pick(
        self, workspace: Path, commit: str, *, record_origin: bool = False
    ) -> bool:
        """Cherry-pick a commit or reference into the current branch.

        Args:
            workspace: Repository path in which to perform the cherry-pick.
            commit: Commit hash or reference to cherry-pick.
            record_origin: Append the source commit to the resulting message.

        Returns:
            ``True`` if the cherry-pick succeeded.
        """
        if not self.is_clean(workspace):
            self.logger.warning("Cannot cherry-pick into dirty workspace %s", workspace)
            return False
        args = ["cherry-pick"]
        if record_origin:
            args.append("-x")
        args.append(commit)
        return self._succeeded(workspace, tuple(args))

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

    @skip_in_dry_run()
    def delete_remote_branch(
        self, workspace: Path, branch: str, expected_head: str
    ) -> bool:
        """Delete a remote branch only if its head is unchanged.

        Args:
            workspace: Repository containing the remote.
            branch: Exact remote branch to delete.
            expected_head: Previously verified remote commit.

        Returns:
            Whether the guarded deletion succeeded.

        Raises:
            ValueError: If the expected head is empty.
        """
        if not expected_head:
            raise ValueError("An expected remote head is required")
        return self._succeeded(
            workspace,
            (
                "push",
                f"--force-with-lease=refs/heads/{branch}:{expected_head}",
                "origin",
                f":refs/heads/{branch}",
            ),
        )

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

    @skip_in_dry_run()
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

    @skip_in_dry_run()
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

    @skip_in_dry_run()
    def commit(
        self,
        workspace: Path,
        message: str | None,
        *,
        paths: Sequence[Path] | None = None,
        all_changes: bool = False,
        amend: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> bool:
        """Commit staged, selected, or all worktree changes.

        Args:
            workspace: Repository path containing the changes.
            message: Commit message, or ``None`` to preserve an amended
                commit's message.
            paths: Selected paths to stage; unrelated changes are rejected.
                Omit to use the existing index.
            all_changes: Stage all worktree changes before committing.
            amend: Amend the current commit instead of creating one.
            env: Optional environment for Git commands.

        Returns:
            Whether the commit succeeded or no regular commit was needed.

        Raises:
            ValueError: If commit options are incompatible or a new commit
                has no message.
        """
        if paths is not None and all_changes:
            raise ValueError("Cannot commit selected paths and all changes together")
        if not amend and message is None:
            raise ValueError("A commit message is required")
        if paths is not None:
            selected = list(paths)
            if not selected or not self.is_clean(
                workspace, allowed_paths=selected, env=env
            ):
                self.logger.warning(
                    "Cannot commit selected paths in dirty workspace %s",
                    workspace,
                )
                return False
            if self._run(
                workspace, "add", "--", *(str(path) for path in selected), env=env
            ).returncode:
                return False
        elif all_changes:
            if self.is_clean(workspace, env=env):
                return True
            if self._run(workspace, "add", "--all", env=env).returncode:
                return False

        if not amend:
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

        args = ["commit"]
        if amend:
            args.append("--amend")
        if message is None:
            args.append("--no-edit")
        else:
            args.extend(("-m", message))
        return self._succeeded(workspace, tuple(args), env=env)

    @skip_in_dry_run()
    def push_branch(
        self,
        workspace: Path,
        branch: str,
        *,
        expected_remote_head: str | None = None,
        only_if_absent: bool = False,
        no_follow_tags: bool = False,
    ) -> bool:
        """Push a local branch to the matching branch on ``origin``.

        Args:
            workspace: Repository path containing the local branch.
            branch: Local branch name to push.
            expected_remote_head: Required remote commit when pushing a rebase.
            only_if_absent: Create the remote branch only if it does not exist.
            no_follow_tags: Do not automatically push reachable tags.

        Returns:
            ``True`` if the branch was pushed successfully.
        """
        args = ["push"]
        if no_follow_tags:
            args.append("--no-follow-tags")
        if only_if_absent and expected_remote_head is not None:
            raise ValueError(
                "Cannot require an absent remote branch and an expected remote head"
            )
        if only_if_absent:
            args.append(f"--force-with-lease=refs/heads/{branch}:")
        elif expected_remote_head is not None:
            if not expected_remote_head:
                self.logger.error("Cannot force-push without an expected remote head")
                return False
            args.append(
                f"--force-with-lease=refs/heads/{branch}:{expected_remote_head}"
            )
        args.extend(("origin", f"{branch}:refs/heads/{branch}"))
        return self._succeeded(workspace, tuple(args))

    def origin_matches(
        self, workspace: Path, expected_url: str, *, fetch_only: bool = False
    ) -> bool:
        """Check that the origin URLs match the setup URL.

        Args:
            workspace: Layer repository worktree.
            expected_url: URL declared in the product setup.
            fetch_only: Check only the fetch URL, not the push URL.

        Returns:
            Whether the requested effective origin URLs match exactly.
        """
        if self._origin_urls(workspace) != [expected_url]:
            return False
        if fetch_only:
            return True
        return self._origin_urls(workspace, push=True) == [expected_url]

    def fetch_ref(
        self, workspace: Path, reference: str, *, update_tracking: bool = True
    ) -> bool:
        """Fetch a remote branch or an advertised branch or tag ref.

        Args:
            workspace: Repository path in which to fetch.
            reference: Branch name when updating its tracking ref, otherwise a
                full branch or tag ref.
            update_tracking: Update ``origin/<branch>`` instead of fetching
                without changing local refs or FETCH_HEAD.

        Returns:
            ``True`` if the fetch succeeded.
        """
        if not update_tracking:
            valid = self._run(
                workspace, "check-ref-format", reference, log_failure=False
            )
            if valid.returncode or not reference.startswith(
                ("refs/heads/", "refs/tags/")
            ):
                self.logger.warning("Invalid remote ref %s", reference)
                return False
            return self._succeeded(
                workspace,
                ("fetch", "--no-tags", "--no-write-fetch-head", "origin", reference),
            )
        return self._succeeded(
            workspace,
            (
                "fetch",
                "origin",
                f"+refs/heads/{reference}:refs/remotes/origin/{reference}",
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

    @overload
    def list_remote_branches(
        self,
        workspace: Path,
        prefix: str,
        *,
        include_tags_and_oids: Literal[False] = False,
    ) -> list[str]: ...

    @overload
    def list_remote_branches(
        self, workspace: Path, prefix: str, *, include_tags_and_oids: Literal[True]
    ) -> dict[str, str]: ...

    def list_remote_branches(
        self, workspace: Path, prefix: str, *, include_tags_and_oids: bool = False
    ) -> list[str] | dict[str, str]:
        """List remote branches, optionally including tags and object IDs.

        Args:
            workspace: Repository containing the remote.
            prefix: Prefix of branch and tag names to include.
            include_tags_and_oids: Return full ref names and object IDs,
                including peeled ``^{}`` entries for annotated tags.

        Returns:
            Sorted branch names by default, or a mapping of full refs to their
            advertised object IDs when details are requested.

        Raises:
            RuntimeError: If the remote cannot be inspected or its output is invalid.
        """
        args = ["ls-remote", "--heads"]
        if include_tags_and_oids:
            args.append("--tags")
        args.extend(("origin", f"refs/heads/{prefix}*"))
        if include_tags_and_oids:
            args.append(f"refs/tags/{prefix}*")
        result = self._run(workspace, *args)
        if result.returncode != 0:
            raise RuntimeError(f"Unable to list remote branches with prefix {prefix}")
        refs: dict[str, str] = {}
        allowed_prefixes = (f"refs/heads/{prefix}",)
        if include_tags_and_oids:
            allowed_prefixes += (f"refs/tags/{prefix}",)
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) != 2 or not parts[1].startswith(allowed_prefixes):
                raise RuntimeError(f"Invalid remote branch listing: {line}")
            refs[parts[1]] = parts[0]
        if include_tags_and_oids:
            return dict(sorted(refs.items()))
        return sorted(ref.removeprefix("refs/heads/") for ref in refs)

    def list_changed_files(
        self,
        workspace: Path,
        base: str = "HEAD",
        reference: str | None = None,
        *,
        staged: bool = False,
    ) -> list[Path]:
        """List changed paths since a merge base or in a single-parent commit.

        If ``reference`` is omitted, ``base`` is treated as a single-parent
        commit and its paths are compared with its first parent.

        Args:
            workspace: Repository containing the references.
            base: Base reference, or the commit to inspect if ``reference`` is
                omitted.
            reference: Branch or commit to compare with ``base``.
            staged: List paths in the index instead of comparing references.

        Returns:
            Changed repository-relative paths.

        Raises:
            RuntimeError: If Git cannot inspect the references or the commit
                does not have exactly one parent.
        """
        if staged:
            args = ("diff", "--cached", "--name-only", "-z", "--")
            log_failure = True
        elif reference is None:
            log_failure = False
            parents = self._run(
                workspace,
                "rev-list",
                "--parents",
                "-n",
                "1",
                base,
                log_failure=False,
            )
            if parents.returncode or len(parents.stdout.split()) != 2:
                raise RuntimeError("Expected an existing single-parent layer commit")
            args = (
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--no-renames",
                "-z",
                f"{base}^",
                base,
                "--",
            )
        else:
            log_failure = True
            args = ("diff", "--name-only", "-z", f"{base}...{reference}", "--")
        result = self._run(workspace, *args, log_failure=log_failure)
        if result.returncode != 0:
            if staged:
                raise RuntimeError(f"Unable to inspect staged paths in {workspace}")
            if reference is None:
                raise RuntimeError("Unable to inspect layer commit paths")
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

    @skip_in_dry_run()
    def delete_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a branch only when Git considers it safely merged.

        Args:
            workspace: Repository path containing the branch.
            branch: Local branch name to delete.

        Returns:
            ``True`` if the branch was deleted successfully.
        """
        return self._succeeded(workspace, ("branch", "--delete", branch))

    @skip_in_dry_run()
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
