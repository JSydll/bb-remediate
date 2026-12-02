"""Provide an adapter for image builds and tests with BitBake.

The adapter runs image build and test targets in prepared workspace
environments.
"""

from bb_remediate.workspace import Workspace


class Bitbake:
    """Build BitBake image targets in remediation workspaces.

    This class delegates command execution to a prepared workspace while
    exposing a simple success/failure result.
    """

    def build_image(self, workspace: Workspace, image_name: str) -> bool:
        """Build an image in a workspace.

        Args:
            workspace: Prepared build workspace and environment.
            image_name: Image target.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        result = workspace.run(["bitbake", image_name])
        return result.returncode == 0

    def run_ptests(self, workspace: Workspace, image_name: str) -> bool:
        """Run the ptest suite configured for a test image.

        Args:
            workspace: Prepared build workspace and environment.
            image_name: Image target configured to run its ptest suite.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        result = workspace.run(["bitbake", image_name, "-c", "testimage"])
        return result.returncode == 0
