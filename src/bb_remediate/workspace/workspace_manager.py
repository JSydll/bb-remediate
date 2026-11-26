from bb_remediate import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace.git_client import GitClient


class WorkspaceManager:
    """Manages task workspaces, branches, and staging integration.

    Args:
        git: Git operations adapter.
        config: Workflow paths and branch settings.
    """

    def __init__(self, git: GitClient, config: WorkflowConfig) -> None:
        """Initialize the workspace manager.

        Args:
            git: Git operations adapter.
            config: Workflow configuration.
        """

    def recreate_staging_branch(self) -> bool:
        """Recreate staging from the main branch.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def create_assessment_branch(self, task: PackageRemediationTask) -> str:
        """Create a package assessment branch.

        Args:
            task: Package task.

        Returns:
            Created branch name.
        """

    def create_patch_branch(self, task: PackageRemediationTask) -> str:
        """Create a package patch branch from main.

        Args:
            task: Package task.

        Returns:
            Created branch name.
        """

    def create_layer_patch_branch(self, task: LayerRemediationTask) -> str:
        """Create a layer revision patch branch.

        Args:
            task: Layer task.

        Returns:
            Created branch name.
        """

    def list_pending_patch_branches(self) -> list[str]:
        """List patch branches pending in the staging queue.

        Returns:
            Pending branch names.
        """

    def collect_on_staging(self, task: PackageRemediationTask) -> bool:
        """Collect a package task on staging.

        Args:
            task: Completed package task.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def collect_layer_on_staging(self, task: LayerRemediationTask) -> bool:
        """Collect a layer task on staging.

        Args:
            task: Completed layer task.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def cleanup_completed_branches(self) -> bool:
        """Clean up completed task branches and workspaces.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
