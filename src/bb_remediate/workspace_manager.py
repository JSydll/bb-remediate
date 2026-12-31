"""Coordinate remediation work across Git workspaces and workflow branches.

The manager prepares configured repositories, assigns tasks to workspaces,
and creates, publishes, collects, and cleans workflow branches.
"""

import hashlib
import logging
import re
from pathlib import Path
from zlib import crc32

from bb_remediate import (
    ASSESSMENT_BRANCH_PREFIX,
    ASSESSMENT_LAYER_BRANCH_PREFIX,
    ASSESSMENT_STRATEGY_BRANCH_PREFIX,
    PATCH_BRANCH_PREFIX,
    PATCH_LAYER_BRANCH_PREFIX,
)
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.diagnostics import traced
from bb_remediate.tasks import (
    LayerRemediationTask,
    PackageRemediationTask,
    RemediationTask,
    RemediationTaskVisitor,
)
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


@traced
class WorkspaceManager:
    """Manages task workspaces, branches, and staging integration.

    The first configured workspace is the integration workspace. Additional
    workspaces are assigned consistently to package tasks.
    """

    def __init__(
        self,
        git: GitClient,
        config: WorkflowConfig,
        layer_manager: LayerSetupManager | None = None,
    ) -> None:
        """Initialize the manager and prepare all configured workspaces.

        Args:
            git: Git operations interface used to manage branches and commits.
            config: Workflow configuration containing workspace and branch settings.
            layer_manager: Optional layer setup manager for layer patching.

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
        self.layer_manager = layer_manager
        self._sync_layers = False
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

    def enable_layer_synchronization(self) -> None:
        """Synchronize all configured workspaces before processing layer tasks."""
        if self.layer_manager is None:
            raise RuntimeError("Layer checkout synchronization is not configured")
        for workspace in self._workspaces.values():
            self.layer_manager.synchronize_all(workspace)
        self._sync_layers = True

    def _synchronize_layers(self, root: Path) -> None:
        if self._sync_layers:
            if self.layer_manager is None or root.resolve() not in self._workspaces:
                raise RuntimeError(f"No layer synchronizer for workspace {root}")
            self.layer_manager.synchronize_all(self._workspaces[root.resolve()])

    def get_workspace(
        self,
        task: RemediationTask,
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
        """Recreate the staging branch from the fetched remote main branch.

        Returns:
            ``True`` if the staging branch was synchronized successfully.
        """
        workspace = self.integration_workspace
        if not self.git.fetch_ref(workspace, self.config.main_branch):
            return False
        return self.git.synchronize_branch(
            workspace, self.config.staging_branch, f"origin/{self.config.main_branch}"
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
            ``True`` if the commit was created or no changes needed committing.
        """
        return self.git.commit(workspace, message, paths=paths)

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
        self._prepare_feature_branch(workspace or self.get_workspace(task), branch)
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
        self._prepare_feature_branch(workspace or self.get_workspace(task), branch)
        return branch

    def get_patch_branch_name(
        self, task: PackageRemediationTask | LayerRemediationTask
    ) -> str:
        """Return the deterministic patch branch name for a task.

        Args:
            task: Package or layer remediation task.

        Returns:
            The task's patch branch name.

        Raises:
            ValueError: If the task name has no branch-safe characters.
        """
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

    def _prepare_remote_feature_branch(
        self, workspace: Path, branch: str, *, recovery_heads: tuple[str, ...] = ()
    ) -> bool:
        remote_exists = self.git.remote_branch_exists(workspace, branch)
        local_exists = branch in self.git.list_branches(workspace, branch)
        if not self.git.fetch_ref(workspace, self.config.main_branch):
            raise RuntimeError("Unable to fetch main for feature branch")
        if remote_exists:
            if not self.git.fetch_ref(workspace, branch):
                raise RuntimeError(f"Unable to fetch feature branch {branch}")
            remote_head = self.git.head_commit_at_ref(workspace, f"origin/{branch}")
            if local_exists:
                local_head = self.git.head_commit_at_ref(workspace, branch)
                if local_head != remote_head:
                    raise RuntimeError(
                        f"Local and remote branch {branch} differ; manual resolution required"
                    )
                succeeded = self.git.checkout_branch(workspace, branch)
            else:
                succeeded = self.git.checkout_remote_branch(workspace, branch)
        else:
            if local_exists:
                local_head = self.git.head_commit_at_ref(workspace, branch)
                if local_head not in recovery_heads:
                    raise RuntimeError(
                        f"Local-only branch {branch} requires manual resolution"
                    )
                succeeded = self.git.checkout_branch(workspace, branch)
            else:
                succeeded = self.git.create_branch(
                    workspace, branch, f"origin/{self.config.main_branch}"
                )
        if not succeeded:
            raise RuntimeError(f"Unable to prepare feature branch {branch}")
        self._synchronize_layers(workspace)
        return remote_exists

    def rebase_patch_branch(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
        workspace: Path | Workspace,
    ) -> bool:
        """Rebase a pending branch onto remote main and publish with a lease.

        Args:
            task: Task whose prepared patch branch is to be rebased.
            workspace: Workspace containing the checked-out patch branch.

        Returns:
            ``True`` if the branch was rebased and pushed successfully.

        Raises:
            RuntimeError: If Git cannot inspect the workspace or resolve a
                required reference.
        """
        root = self.workspace_root(workspace)
        branch = task.feature_branch
        if branch is None or not self.git.fetch_ref(root, self.config.main_branch):
            return False
        expected = self.git.head_commit(root)
        if self.git.head_commit_at_ref(root, f"origin/{branch}") != expected:
            self.logger.error("Patch branch %s changed before rebase", branch)
            return False
        if not self.git.rebase_branch(root, f"origin/{self.config.main_branch}"):
            return False
        self._synchronize_layers(root)
        return self.git.push_branch(root, branch, expected_remote_head=expected)

    def create_patch_branch(
        self,
        task: PackageRemediationTask,
        workspace: Path | Workspace | None = None,
    ) -> str:
        """Create or resume a package patch branch from main.

        Sets the task's ``is_resumable`` flag when the branch exists remotely.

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
        task.is_resumable = self._prepare_remote_feature_branch(root, branch)
        return branch

    def create_layer_patch_branch(
        self,
        task: LayerRemediationTask,
        workspace: Path | Workspace | None = None,
        *,
        recovery_heads: tuple[str, ...] = (),
    ) -> str:
        """Create or resume a layer patch branch from main.

        Sets the task's ``is_resumable`` flag when the branch exists remotely.

        Args:
            task: Layer remediation task associated with the branch.
            workspace: Optional workspace or path; defaults to the task's
                assigned workspace.
            recovery_heads: Verified local-only heads permitted for recovery.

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
        task.is_resumable = self._prepare_remote_feature_branch(
            root, branch, recovery_heads=recovery_heads
        )
        return branch

    def create_reassessment_branch(
        self, task: PackageRemediationTask, workspace: Path | Workspace
    ) -> str:
        """Create a new reassessment branch from the latest remote main.

        Args:
            task: Package requiring reassessment.
            workspace: Clean review workspace.

        Returns:
            The new review branch name.

        Raises:
            RuntimeError: If main cannot be fetched or the branch exists or
                cannot be created.
            ValueError: If the task name has no branch-safe characters.
        """
        root = self.workspace_root(workspace)
        if not self.git.fetch_ref(root, self.config.main_branch):
            raise RuntimeError("Unable to fetch main for reassessment")
        base = self.git.head_commit_at_ref(root, f"origin/{self.config.main_branch}")
        branch = self.get_reassessment_branch_name(task)
        if self.git.remote_branch_exists(root, branch) or (
            branch in self.git.list_branches(root, branch)
        ):
            raise RuntimeError(
                f"Reassessment branch {branch} already exists; manual resolution required"
            )
        if not self.git.create_branch(root, branch, base):
            raise RuntimeError(f"Unable to create reassessment branch {branch}")
        return branch

    def get_reassessment_branch_name(self, task: PackageRemediationTask) -> str:
        """Return the deterministic reassessment branch for a package."""
        return self._task_branch(ASSESSMENT_STRATEGY_BRANCH_PREFIX, task.name)

    def publish_new_review_branch(
        self, workspace: Path | Workspace, branch: str
    ) -> bool:
        """Publish a clean review branch without replacing remote work.

        Args:
            workspace: Review workspace containing the committed proposal.
            branch: Branch to create on the remote.

        Returns:
            ``True`` if the branch was published.

        Raises:
            RuntimeError: If Git cannot inspect the workspace.
        """
        root = self.workspace_root(workspace)
        if self.git.current_branch(root) != branch or not self.git.is_clean(root):
            self.logger.error("Review branch %s is not clean and checked out", branch)
            return False
        return self.git.push_branch(root, branch, only_if_absent=True)

    def discard_unpublished_work(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
        workspace: Path | Workspace,
    ) -> bool:
        """Discard an abandoned, unpublished feature branch and return to remote main.

        Args:
            task: Patch task whose clean workspace was modified by feature branch work.
            workspace: Workspace containing the task's patch branch.

        Returns:
            ``True`` if the workspace was cleaned and the local branch deleted.
        """
        root = self.workspace_root(workspace)
        branch = task.feature_branch
        if (
            task.is_resumable
            or branch is None
            or branch != self.get_patch_branch_name(task)
            or self.git.current_branch(root) != branch
            or self.git.remote_branch_exists(root, branch)
        ):
            self.logger.error(
                "Cannot discard published or mismatched patch for %s", task.name
            )
            return False
        if not self.git.fetch_ref(root, self.config.main_branch):
            return False
        base = self.git.head_commit_at_ref(root, f"origin/{self.config.main_branch}")
        if not self.git.discard_changes(root) or not self.git.checkout_detached(
            root, base
        ):
            self.logger.error("Unable to clean abandoned patch workspace %s", root)
            return False
        if self.git.remote_branch_exists(root, branch):
            self.logger.error("Patch branch %s was published during cleanup", branch)
            return False
        if not self.git.delete_abandoned_branch(root, branch):
            self.logger.error("Unable to delete abandoned patch branch %s", branch)
            return False
        return True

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
        """Merge a published package task head into staging.

        Args:
            task: Package remediation task whose patch branch is collected.
            workspace: Optional source workspace or path; currently unused.
                The branch is fetched into the integration workspace.
            feature_head: Published feature commit to integrate.

        Returns:
            ``True`` if the commit was already collected or merged.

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
        """Merge a published layer task head into staging.

        Args:
            task: Layer remediation task whose patch branch is collected.
            workspace: Optional source workspace or path; currently unused.
                The branch is fetched into the integration workspace.
            feature_head: Published feature commit to integrate.

        Returns:
            ``True`` if the commit was already collected or merged.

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
        self._prepare_remote_feature_branch(self.workspace_root(workspace), branch)

    def publish_branch(
        self,
        task: PackageRemediationTask | LayerRemediationTask,
        workspace: Path | Workspace,
        branch: str | None = None,
        *,
        expected_remote_head: str | None = None,
        only_if_absent: bool = False,
    ) -> bool:
        """Commit task changes and publish its feature branch to origin.

        Args:
            task: Remediation task to publish.
            workspace: Source workspace containing the task changes.
            branch: Optional explicit branch name. Defaults to the task's
                prepared feature branch.
            expected_remote_head: Require this remote head when updating.
            only_if_absent: Require that the remote branch does not exist.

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
        if not self.git.commit(source, f"Remediate {task.name}", all_changes=True):
            self.logger.error("Unable to commit task changes for %s", task.name)
            return False
        if expected_remote_head is None and not only_if_absent:
            pushed = self.git.push_branch(source, branch)
        else:
            pushed = self.git.push_branch(
                source,
                branch,
                expected_remote_head=expected_remote_head,
                only_if_absent=only_if_absent,
            )
        if not pushed:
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
            self.logger.error("Missing published head for %s", branch)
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
        self._synchronize_layers(target)
        if not self.git.fetch_ref(target, branch):
            self.logger.error("Unable to fetch task branch %s from origin", branch)
            return False
        if self.git.head_commit_at_ref(target, f"origin/{branch}") != feature_head:
            self.logger.error("Published task branch %s changed before staging", branch)
            return False
        if self.git.is_merged(target, feature_head, self.config.staging_branch):
            return True
        succeeded = self.git.merge_branch(target, feature_head)
        if succeeded:
            self._synchronize_layers(target)
        return succeeded

    @staticmethod
    def _task_branch(prefix: str, identifier: str) -> str:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", identifier).strip("-._")
        if not slug:
            raise ValueError("Task identifier must contain a branch-safe character")
        if slug != identifier:
            digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:12]
            slug = f"{slug[:48]}-{digest}"
        return f"{prefix}{slug}"
