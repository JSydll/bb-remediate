from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace.bitbake import Bitbake
from bb_remediate.workspace.pullrequest_backend import PullRequestBackend
from bb_remediate.workspace.workspace_manager import WorkspaceManager


class Remediator:
    """Coordinates assessment and patching for one product.

    Args:
        config: Product workflow configuration.
        workspace_manager: Branch and workspace manager.
        assessment_engine: Assessment coordinator.
        patch_engine: Patch strategy dispatcher.
        bitbake: Image build adapter.
        pr_backend: Pull request adapter.

    Note:
        Prepares assessment proposals and patches approved pending records.
    """

    def __init__(
        self,
        config: WorkflowConfig,
        workspace_manager: WorkspaceManager,
        assessment_engine: AssessmentEngine,
        patch_engine: PatchEngine,
        bitbake: Bitbake,
        pr_backend: PullRequestBackend,
    ) -> None:
        pass

    def assess(self) -> bool:
        """Assess findings and prepare review branches.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def patch(self) -> bool:
        """Patch approved pending records and run build gates.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def run(self) -> bool:
        """Run assessment followed by patching.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
