"""Provide adapters for Yocto recipe builds and devtool workflows.

The operations run BitBake and devtool commands in prepared workspace
environments and report command success through boolean return values.
"""

from bb_remediate.workspace import Workspace


class BitbakeDevtool:
    """Build recipes and manage their source changes with devtool.

    Each operation delegates to the workspace environment and leaves result
    handling to the caller through a simple success/failure boolean.
    """

    def build_recipe(self, workspace: Workspace, recipe: str) -> bool:
        """Build a recipe.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return workspace.run(["devtool", "build", recipe]).returncode == 0

    def modify(self, workspace: Workspace, recipe: str) -> bool:
        """Prepare a recipe for source changes.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return workspace.run(["devtool", "modify", recipe]).returncode == 0

    def finish(self, workspace: Workspace, recipe: str) -> bool:
        """Apply source changes to layer metadata.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return workspace.run(["devtool", "finish", recipe]).returncode == 0
