from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace.bitbake import Bitbake
from bb_remediate.workspace.pullrequest_backend import PullRequestBackend
from bb_remediate.workspace.workspace_manager import WorkspaceManager


class Remediator:
    """Central orchestrator to assess unhandled vulnerabilities and trigger their patching if found required in the remediation strategy."""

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

    def assess() -> None:
        """Runs the AssessmentAgent with as much parallelization as configured in the WorkflowConfig.
        For each remediation task, sets up an asssessment feature branch containing the resulting remediation record that will be reviewed by human developers."""

    def patch() -> None:
        """Executes suitable patchers for all confirmed but pending remediation records.
        Sets up the patching feature branches for the corresponding remediation tasks. Patchers will implement and perform package-scoped builds there.
        Waits for tasks to finish then picks the feature branch to the staging branch and runs a full build."""
