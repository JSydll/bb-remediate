from pathlib import Path


class BitbakeDevtool:
    """Adapter for devtool operations and recipe verification."""

    def build_recipe(self, workspace: Path, recipe: str) -> bool:
        """Build a recipe.

        Args:
            workspace: Build workspace.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def run_ptests(self, workspace: Path, recipe: str) -> bool:
        """Run available recipe ptests.

        Args:
            workspace: Build workspace.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def modify(self, workspace: Path, recipe: str) -> bool:
        """Prepare a recipe for source changes.

        Args:
            workspace: Build workspace.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """

    def finish(self, workspace: Path, recipe: str) -> bool:
        """Apply source changes to layer metadata.

        Args:
            workspace: Build workspace.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
