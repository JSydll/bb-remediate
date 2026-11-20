from bb_remediate.workspace.git_client import GitClient


class WorkspaceManager:
    """Sets up project-wide or package-scoped feature branches, both for providing remediation records in the assessment stage as well as actual code changes in the patching stage.

    Keeps track of multiple workspaces if available and synchronizes the staging of individual remediation tasks.
    """

    def __init__(self, git: GitClient) -> None:
        pass
