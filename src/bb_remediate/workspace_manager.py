"""Coordinate remediation work across Git workspaces and workflow branches.

The manager prepares configured repositories, assigns tasks to workspaces,
and creates, publishes, collects, and cleans workflow branches.
"""

import hashlib
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4
from zlib import crc32

from bb_remediate import (
    ASSESSMENT_BRANCH_PREFIX,
    ASSESSMENT_LAYER_BRANCH_PREFIX,
    ASSESSMENT_STRATEGY_BRANCH_PREFIX,
    PATCH_BRANCH_PREFIX,
    PATCH_LAYER_BRANCH_PREFIX,
)
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


class WorkspaceManager:
    """Manages task workspaces, branches, and staging integration.

    The first configured workspace is the integration workspace. Additional
    workspaces are assigned consistently to package tasks.
    """

    def __init__(self, git: GitClient, config: WorkflowConfig) -> None:
        """Initialize the manager and prepare all configured workspaces.

        Args:
            git: Git operations interface used to manage branches and commits.
            config: Workflow configuration containing workspace and branch settings.

        Raises:
            ValueError: If no workspace root is configured.
            RuntimeError: If a configured workspace cannot be prepared.
        """
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")
        if not config.workspace_roots:
            raise ValueError("At least one workspace root is required")
        roots = [root.resolve() for root in config.workspace_roots]
        if len(set(roots)) != len(roots):
            raise ValueError("Workspace roots must be distinct")
        build_dirs = [
            (root / config.bitbake_build_dir).resolve()
            if config.bitbake_build_dir is not None
            else root
            for root in roots
        ]
        if len(set(build_dirs)) != len(build_dirs):
            raise ValueError("Workspaces must not share a build directory")
        self.git = git
        self.config = config
        self._workspaces: dict[Path, Workspace] = {}
        for root in config.workspace_roots:
            resolved_root = root.resolve()
            workspace_id = hashlib.sha256(
                str(resolved_root).encode("utf-8")
            ).hexdigest()[:16]
            state_dir = config.state_dir / "workspaces" / workspace_id
            self._workspaces[resolved_root] = Workspace.prepare(
                resolved_root,
                state_dir,
                init_script=config.bitbake_init_script,
                build_dir=config.bitbake_build_dir,
            )
        self.integration_workspace = config.workspace_roots[0].resolve()
        self.integration_context = self._workspaces[self.integration_workspace]

    def get_workspace(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
    ) -> Workspace:
        """Return the prepared workspace context assigned to a task.

        Args:
            task: Package or layer remediation task to assign.

        Returns:
            The workspace context selected for the task.
        """
        task_roots = self.config.workspace_roots[1:] or self.config.workspace_roots
        identity = task.name
        root_index = crc32(identity.encode("utf-8")) % len(task_roots)
        return self._workspaces[task_roots[root_index].resolve()]

    @staticmethod
    def workspace_root(workspace: Path | Workspace) -> Path:
        """Get the repository root from a path or prepared task context.

        Args:
            workspace: Workspace context or repository path.

        Returns:
            The repository root path.
        """
        return workspace.root if isinstance(workspace, Workspace) else workspace

    def ensure_clean_state(
        self,
        workspaces: list[Path | Workspace] | None = None,
    ) -> bool:
        """Check that workspaces contain no uncommitted changes.

        This method never resets or removes user changes.

        Args:
            workspaces: Workspaces or repository paths to check. If omitted,
                all configured workspace roots are checked.

        Returns:
            ``True`` if every requested workspace is clean, otherwise ``False``.
        """
        targets = self.config.workspace_roots if workspaces is None else workspaces
        clean = True
        for workspace in targets:
            root = self.workspace_root(workspace)
            if not self.git.is_clean(root):
                self.logger.warning(
                    "Workspace has uncommitted changes: %s",
                    root,
                )
                clean = False
        return clean

    def recreate_staging_branch(self) -> bool:
        """Recreate the staging branch from the configured main branch.

        Returns:
            ``True`` if the staging branch was synchronized successfully.
        """
        workspace = self.integration_workspace
        if not self.git.fetch_branch(workspace, self.config.main_branch):
            return False
        upstream = f"origin/{self.config.main_branch}"
        return self.git.synchronize_branch(
            workspace,
            self.config.staging_branch,
            upstream,
        )

    def commit_paths(
        self,
        workspace: Path,
        paths: list[Path],
        message: str,
    ) -> bool:
        """Commit selected files in a task workspace.

        Args:
            workspace: Repository path containing the files to commit.
            paths: Repository-relative or absolute paths to include.
            message: Commit message to use.

        Returns:
            ``True`` if the commit was created successfully.
        """
        return self.git.commit_paths(workspace, paths, message)

    def create_assessment_branch(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create or resume a package assessment branch.

        Args:
            task: Package remediation task associated with the branch.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.

        Returns:
            The prepared assessment branch name.

        Raises:
            RuntimeError: If the branch cannot be prepared.
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(
            ASSESSMENT_BRANCH_PREFIX,
            task.name,
        )
        self._prepare_feature_branch(
            workspace or self.get_workspace(task),
            branch,
        )
        return branch

    def create_layer_assessment_branch(
        self,
        task: LayerRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create or resume a layer assessment branch.

        Args:
            task: Layer remediation task associated with the branch.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.

        Returns:
            The prepared assessment branch name.

        Raises:
            RuntimeError: If the branch cannot be prepared.
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(
            ASSESSMENT_LAYER_BRANCH_PREFIX,
            task.name,
        )
        self._prepare_feature_branch(
            workspace or self.get_workspace(task),
            branch,
        )
        return branch

    def create_patch_branch(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create or resume a package patch branch from main.

        Args:
            task: Package remediation task associated with the branch.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.

        Returns:
            The prepared patch branch name.

        Raises:
            RuntimeError: If the branch cannot be prepared.
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(PATCH_BRANCH_PREFIX, task.name)
        root = self.workspace_root(workspace or self.get_workspace(task))
        task.resume_existing_branch = self._prepare_patch_branch(root, branch)
        return branch

    def _prepare_patch_branch(self, workspace: Path, branch: str) -> bool:
        """Resume a published branch when available, otherwise create it."""
        remote_exists = self.git.remote_branch_exists(workspace, branch)
        if remote_exists is None:
            raise RuntimeError(f"Unable to check remote branch {branch}")
        local_branches = self.git.list_branches(workspace, branch)
        if remote_exists:
            if not self.git.fetch_branch(workspace, branch):
                raise RuntimeError(f"Unable to fetch remote branch {branch}")
            if branch in local_branches:
                succeeded = self.git.checkout_branch(workspace, branch)
                if succeeded:
                    succeeded = self.git.reset_branch(
                        workspace, f"origin/{branch}"
                    )
            else:
                succeeded = self.git.checkout_remote_branch(workspace, branch)
        else:
            if branch in local_branches:
                if self.git.current_branch(workspace) == branch:
                    if not self.git.checkout_branch(
                        workspace, self.config.main_branch
                    ):
                        raise RuntimeError(
                            f"Unable to leave local-only branch {branch}"
                        )
                if not self.git.delete_unpublished_branch(workspace, branch):
                    raise RuntimeError(f"Unable to discard local-only branch {branch}")
            succeeded = self.git.create_branch(
                workspace,
                branch,
                self.config.main_branch,
            )
        if not succeeded:
            raise RuntimeError(f"Unable to prepare branch {branch} in {workspace}")
        return remote_exists

    def rebase_patch_branch(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
        workspace: Path | Workspace,
    ) -> bool:
        """Rebase a resumed patch branch onto the latest remote main."""
        root = self.workspace_root(workspace)
        branch = task.feature_branch
        if branch is None or not self.git.fetch_branch(root, self.config.main_branch):
            return False
        if self.git.current_branch(root) != branch and not self.git.checkout_branch(
            root, branch
        ):
            return False
        try:
            expected_head = self.git.head_commit(root)
            if not expected_head or self.git.head_commit_at_ref(
                root, f"origin/{branch}"
            ) != expected_head:
                return False
        except RuntimeError:
            return False
        if not self.git.rebase_branch(root, f"origin/{self.config.main_branch}"):
            return False
        return self.git.push_branch(root, branch, expected_remote_head=expected_head)

    def create_layer_patch_branch(
        self,
        task: LayerRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create or resume a layer patch branch from main.

        Args:
            task: Layer remediation task associated with the branch.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.

        Returns:
            The prepared patch branch name.

        Raises:
            RuntimeError: If the branch cannot be prepared.
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(
            PATCH_LAYER_BRANCH_PREFIX,
            task.name,
        )
        root = self.workspace_root(workspace or self.get_workspace(task))
        task.resume_existing_branch = self._prepare_patch_branch(root, branch)
        return branch

    def patch_branch_name(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
    ) -> str:
        """Return the deterministic feature-branch name for a patch task."""
        return task.accept(
            RemediationTaskVisitor(
                on_package_task=lambda package: self._task_branch(
                    PATCH_BRANCH_PREFIX, package.name
                ),
                on_layer_task=lambda layer: self._task_branch(
                    PATCH_LAYER_BRANCH_PREFIX, layer.name
                ),
            )
        )

    def create_strategy_review_branch(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create a fresh assessment branch for a replacement strategy proposal.

        Args:
            task: Package task associated with the strategy proposal.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.

        Returns:
            The prepared strategy review branch name.

        Raises:
            RuntimeError: If the branch cannot be prepared.
            ValueError: If the generated branch name has no branch-safe characters.
        """
        branch = self._task_branch(
            ASSESSMENT_STRATEGY_BRANCH_PREFIX,
            task.name,
        )
        self._prepare_feature_branch(workspace or self.get_workspace(task), branch)
        return branch

    def create_reassessment_branch(
        self, task: PackageRemediationTask, workspace: Path | Workspace
    ) -> str:
        """Create a fresh reassessment branch from the latest remote main.

        Args:
            task: Package requiring reassessment.
            workspace: Clean review workspace.

        Returns:
            Name of the new branch.

        Raises:
            RuntimeError: If main cannot be fetched or the branch created.
        """
        root = self.workspace_root(workspace)
        if not self.git.fetch_branch(root, self.config.main_branch):
            raise RuntimeError("Unable to fetch main for reassessment")
        base = self.git.head_commit_at_ref(root, f"origin/{self.config.main_branch}")
        branch = self._task_branch(ASSESSMENT_STRATEGY_BRANCH_PREFIX, task.name)
        remote_exists = self.git.remote_branch_exists(root, branch)
        if remote_exists is not False or branch in self.git.list_branches(root, branch):
            raise RuntimeError(
                f"Reassessment branch {branch} already exists or cannot be checked; "
                "manual resolution is required"
            )
        if not self.git.create_branch(root, branch, base):
            raise RuntimeError(f"Unable to create reassessment branch {branch}")
        return branch

    def publish_new_review_branch(
        self, workspace: Path | Workspace, branch: str
    ) -> bool:
        """Publish a clean review branch only if no remote branch exists.

        Args:
            workspace: Review workspace containing the committed proposal.
            branch: Deterministic branch to create on the remote.

        Returns:
            Whether the branch was published without replacing remote work.
        """
        root = self.workspace_root(workspace)
        if self.git.current_branch(root) != branch or not self.git.is_clean(root):
            self.logger.error("Review branch %s is not clean and checked out", branch)
            return False
        return self.git.push_new_branch(root, branch)

    @contextmanager
    def review_workspace(self, workspace: Path | Workspace) -> Iterator[Path | Workspace]:
        """Isolate review writes and preserve any incomplete review on failure.

        Args:
            workspace: Original task workspace.

        Yields:
            An isolated worktree rooted at the task's current commit.

        Raises:
            RuntimeError: If the worktree cannot be created.
        """
        root = self.workspace_root(workspace)
        path = (self.config.state_dir / "review-worktrees" / uuid4().hex).resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        if not self.git.add_review_worktree(root, path, "HEAD"):
            raise RuntimeError(f"Unable to create review worktree for {root}")
        try:
            yield path
        finally:
            if not self.git.remove_review_worktree(root, path):
                self.logger.error("Review worktree retained with changes at %s", path)

    def list_pending_patch_branches(self) -> list[str]:
        """List patch branches not yet merged into the main branch.

        Returns:
            Unmerged patch branch names from the integration workspace.
        """
        workspace = self.integration_workspace
        branches = self.git.list_branches(workspace, PATCH_BRANCH_PREFIX)
        return [
            branch
            for branch in branches
            if not self.git.is_merged(workspace, branch, self.config.main_branch)
        ]

    def collect_on_staging(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace | None = None,
        *,
        feature_head: str,
    ) -> bool:
        """Merge the expected package task head into staging.

        Args:
            task: Package remediation task whose patch branch is collected.
            workspace: Optional source workspace or path; defaults to the
                task's assigned workspace.
            feature_head: Published feature commit to integrate.

        Returns:
            ``True`` if the expected commit was already collected or merged.

        Raises:
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(PATCH_BRANCH_PREFIX, task.name)
        return self._collect_on_staging(
            branch,
            feature_head,
        )

    def collect_layer_on_staging(
        self,
        task: LayerRemediationTask,
        workspace: Path | Workspace | None = None,
        *,
        feature_head: str,
    ) -> bool:
        """Merge the expected layer task head into staging.

        Args:
            task: Layer remediation task whose patch branch is collected.
            workspace: Optional source workspace or path; defaults to the
                task's assigned workspace.
            feature_head: Published feature commit to integrate.

        Returns:
            ``True`` if the expected commit was already collected or merged.

        Raises:
            ValueError: If the task name has no branch-safe characters.
        """
        branch = self._task_branch(
            PATCH_LAYER_BRANCH_PREFIX,
            task.name,
        )
        return self._collect_on_staging(
            branch,
            feature_head,
        )

    def cleanup_completed_branches(self) -> bool:
        """Delete assessment and patch branches already merged into main.

        Returns:
            ``True`` if all completed branches were handled successfully.
        """
        prefixes = (ASSESSMENT_BRANCH_PREFIX, PATCH_BRANCH_PREFIX)
        branches_by_workspace: dict[Path, set[str]] = {}
        completed: set[str] = set()

        for workspace in self.config.workspace_roots:
            branches = {
                branch
                for prefix in prefixes
                for branch in self.git.list_branches(workspace, prefix)
            }
            merged = {
                branch
                for branch in branches
                if self.git.is_merged(workspace, branch, self.config.main_branch)
            }
            branches_by_workspace[workspace] = merged
            completed.update(merged)

        for workspace, branches in branches_by_workspace.items():
            if self.git.current_branch(
                workspace
            ) in branches and not self.git.checkout_branch(
                workspace, self.config.main_branch
            ):
                return False

        succeeded = True
        for workspace, branches in branches_by_workspace.items():
            for branch in sorted(branches):
                if branch in self.git.list_branches(workspace, branch):
                    succeeded = self.git.delete_branch(workspace, branch) and succeeded

        if completed and not succeeded:
            self.logger.warning(
                "One or more completed workflow branches could not be deleted"
            )
        return succeeded

    def _prepare_feature_branch(
        self,
        workspace: Path | Workspace,
        branch: str,
    ) -> None:
        workspace = self.workspace_root(workspace)
        branches = self.git.list_branches(workspace, branch)
        if branch in branches:
            succeeded = self.git.checkout_branch(workspace, branch)
        else:
            succeeded = self.git.create_branch(
                workspace,
                branch,
                self.config.main_branch,
            )
        if not succeeded:
            raise RuntimeError(f"Unable to prepare branch {branch} in {workspace}")

    def publish_branch(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
        workspace: Path | Workspace,
        branch: str | None = None,
    ) -> bool:
        """Commit task changes and publish its feature branch to origin.

        Args:
            task: Remediation task to publish.
            workspace: Source workspace containing the task changes.
            branch: Optional explicit branch name. Defaults to the task's
                prepared feature branch.

        Returns:
            ``True`` if the changes were committed and pushed successfully.
        """
        branch = branch or task.feature_branch
        if branch is None:
            self.logger.error("No feature branch prepared for %s", task.name)
            return False
        source = self.workspace_root(workspace)
        if self.git.current_branch(source) != branch:
            self.logger.error(
                "Task %s is not on its prepared branch %s", task.name, branch
            )
            return False
        if not self.git.commit_all(source, f"Remediate {task.name}"):
            self.logger.error("Unable to commit task changes for %s", task.name)
            return False
        if not self.git.push_branch(source, branch):
            self.logger.error("Unable to push task branch %s", branch)
            return False
        return True

    def _collect_on_staging(
        self,
        branch: str,
        feature_head: str,
    ) -> bool:
        target = self.integration_workspace
        if not feature_head:
            return False
        if not self.git.is_clean(target):
            self.logger.warning(
                "Cannot collect %s into dirty staging workspace %s",
                branch,
                target,
            )
            return False

        if not self.git.checkout_branch(target, self.config.staging_branch):
            return False
        if not self.git.fetch_branch(target, branch):
            self.logger.error("Unable to fetch task branch %s from origin", branch)
            return False
        try:
            remote_head = self.git.head_commit_at_ref(target, f"origin/{branch}")
        except RuntimeError:
            return False
        if remote_head != feature_head:
            self.logger.error("Published task branch %s changed before staging", branch)
            return False
        if self.git.is_merged(target, feature_head, self.config.staging_branch):
            return True
        if not self.git.merge_branch(target, feature_head):
            self.logger.error(
                "Unable to merge complete task branch %s into staging",
                branch,
            )
            return False
        staging_head = self.git.head_commit(target)
        if not self.git.is_merged(target, feature_head, staging_head):
            self.logger.error("Staging does not contain tested task head %s", feature_head)
            return False
        return True

    @staticmethod
    def _task_branch(prefix: str, identifier: str) -> str:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", identifier).strip("-._")
        if not slug:
            raise ValueError("Task identifier must contain a branch-safe character")
        if slug != identifier:
            digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:12]
            slug = f"{slug[:48]}-{digest}"
        return f"{prefix}{slug}"
