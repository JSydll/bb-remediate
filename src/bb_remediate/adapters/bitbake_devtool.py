"""Provide adapters for Yocto recipe builds and devtool workflows.

The operations run BitBake and devtool commands in prepared workspace
environments and report command success through boolean return values.
"""

from pathlib import Path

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
        rc = workspace.run(["devtool", "build", recipe])
        return rc.returncode == 0

    def modify(self, workspace: Workspace, recipe: str) -> bool:
        """Prepare a recipe for source changes.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        rc = workspace.run(["devtool", "modify", recipe])
        return rc.returncode == 0

    def get_source_tree(self, workspace: Workspace, recipe: str) -> Path | None:
        """Return the active devtool source directory for a recipe.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name to locate.

        Returns:
            The recipe's active source directory, or ``None`` if it is not
            currently present in the devtool workspace.

        Raises:
            RuntimeError: If devtool cannot report its workspace or reports a
                source directory that does not exist.
        """
        result = workspace.run(
            ["devtool", "status"],
            capture_output=True,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"Unable to read devtool workspace status: {result.stderr.strip()}"
            )

        for line in result.stdout.splitlines():
            name, separator, source_path = line.strip().partition(":")
            if separator and name.strip() == recipe:
                if not source_path.strip():
                    raise RuntimeError(
                        f"Devtool did not report a source directory for {recipe}"
                    )
                path = Path(source_path.strip()).expanduser()
                if not path.is_absolute():
                    path = workspace.build_dir / path
                if not path.is_dir():
                    raise RuntimeError(
                        f"Devtool source directory for {recipe} does not exist: {path}"
                    )
                return path.resolve()
        return None

    def finish(self, workspace: Workspace, recipe: str) -> bool:
        """Apply source changes to layer metadata.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe name.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        rc = workspace.run(["devtool", "finish", recipe])
        return rc.returncode == 0

    def run_package_tests(
        self,
        workspace: Workspace,
        recipe: str,
        task: str,
    ) -> bool:
        """Run a recipe-specific BitBake test task.

        BitBake test tasks are recipe-specific; there is no universal package
        test task. The caller must pass the task provided by the recipe, such
        as ``check`` where available.

        Args:
            workspace: Prepared build workspace and environment.
            recipe: Recipe whose tests should run.
            task: BitBake task name to execute.

        Returns:
            ``True`` if the test task succeeds, otherwise ``False``.
        """
        rc = workspace.run(["bitbake", recipe, "-c", task])
        return rc.returncode == 0
