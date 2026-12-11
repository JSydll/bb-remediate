"""Provide an adapter for BitBake builds, tests, and recipe inspection.

The adapter runs commands in prepared workspace environments.
"""

import re
import shlex
from pathlib import Path

from packaging.version import InvalidVersion, Version

from bb_remediate.workspace import Workspace


class Bitbake:
    """Run BitBake commands in remediation workspaces.

    This class delegates command execution to a prepared workspace while
    exposing build, test, and recipe-validation operations.
    """

    def build(self, workspace: Workspace, target: str) -> bool:
        """Build a recipe or other BitBake target.

        Args:
            workspace: Prepared build workspace and environment.
            target: Recipe or BitBake target to build.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        rc = workspace.run(["bitbake", target])
        return rc.returncode == 0

    def build_image(self, workspace: Workspace, image_name: str) -> bool:
        """Build an image in a workspace.

        Args:
            workspace: Prepared build workspace and environment.
            image_name: Image target.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        return self.build(workspace, image_name)

    def run_ptests(self, workspace: Workspace, image_name: str) -> bool:
        """Run the ptest suite configured for a test image.

        Args:
            workspace: Prepared build workspace and environment.
            image_name: Image target configured to run its ptest suite.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
        rc = workspace.run(["bitbake", image_name, "-c", "testimage"])
        return rc.returncode == 0

    def get_environment(self, workspace: Workspace, recipe: str | None = None) -> str:
        """Return BitBake's parsed environment, optionally for one recipe.

        Args:
            workspace: Prepared BitBake workspace.
            recipe: Optional recipe name whose expanded environment to inspect.

        Returns:
            The text output from ``bitbake -e``.

        Raises:
            RuntimeError: If BitBake cannot inspect the requested environment.
            ValueError: If ``recipe`` is provided but empty.
        """
        if recipe == "":
            raise ValueError("Recipe name cannot be empty")
        command = ["bitbake", "-e"]
        if recipe is not None:
            command.append(recipe)
        result = workspace.run(command, capture_output=True)
        if result.returncode or not isinstance(result.stdout, str):
            if recipe is None:
                raise RuntimeError("Unable to inspect BitBake environment")
            raise RuntimeError(f"Unable to inspect BitBake metadata for {recipe}")
        return result.stdout

    def verify_recipe_versions(
        self,
        workspace: Workspace,
        layer_path: Path,
        requirements: dict[str, list[str]],
        *,
        expected_versions: dict[str, str] | None = None,
    ) -> tuple[str, ...]:
        """Check recipe ownership and fixed versions.

        Args:
            workspace: Prepared BitBake workspace.
            layer_path: Expected BitBake layer directory.
            requirements: Recipe names mapped to their minimum fixed versions.
            expected_versions: Optional reviewed exact versions per recipe.

        Returns:
            Version verification evidence.

        Raises:
            RuntimeError: If metadata or version requirements cannot be verified.
        """
        if not requirements or any(
            not versions or any(not version for version in versions)
            for versions in requirements.values()
        ):
            raise RuntimeError("Every recipe must have fixed-version requirements")
        if expected_versions is not None and set(expected_versions) != set(
            requirements
        ):
            raise RuntimeError("Reviewed versions must cover every recipe")
        evidence = []
        for recipe, minimums in sorted(requirements.items()):
            _, version = self.get_recipe_source_and_version(
                workspace, layer_path, recipe
            )
            if expected_versions is not None and version != expected_versions[recipe]:
                raise RuntimeError(
                    f"Recipe {recipe} does not match the reviewed version"
                )
            for minimum in minimums:
                self._verify_version(recipe, version, minimum)
            evidence.append(f"{recipe}: {version}; version requirements passed")
        return tuple(evidence)

    def get_recipe_source_and_version(
        self, workspace: Workspace, layer_path: Path, recipe: str
    ) -> tuple[Path, str]:
        """Return a recipe's source file and version within the expected layer.

        Args:
            workspace: Prepared BitBake workspace.
            layer_path: Expected BitBake layer directory.
            recipe: BitBake recipe name.

        Returns:
            Resolved recipe file and version.

        Raises:
            RuntimeError: If metadata is missing, ambiguous or mismatched.
        """
        metadata = self._parse_recipe_identity_and_version(
            self.get_environment(workspace, recipe)
        )
        if metadata.get("PN") != recipe:
            raise RuntimeError(f"BitBake resolved an unexpected recipe for {recipe}")
        source = metadata.get("FILE")
        if not source or not Path(source).resolve().is_relative_to(
            layer_path.resolve()
        ):
            raise RuntimeError(f"Recipe {recipe} is not provided by the expected layer")
        version = metadata.get("PV")
        if not version:
            raise RuntimeError(f"BitBake did not provide a version for {recipe}")
        return Path(source).resolve(), version

    @staticmethod
    def _verify_version(
        recipe: str,
        actual: str,
        minimum: str,
    ) -> None:
        try:
            actual_version = Version(actual)
            minimum_version = Version(minimum)
        except InvalidVersion as exc:
            raise RuntimeError(
                f"Unable to compare recipe {recipe} version {actual!r} "
                f"with minimum {minimum!r}"
            ) from exc
        if actual_version < minimum_version:
            raise RuntimeError(f"Recipe {recipe} version {actual} is below {minimum}")

    @staticmethod
    def _parse_recipe_identity_and_version(output: str) -> dict[str, str]:
        values: dict[str, str] = {}
        for line in output.splitlines():
            match = re.fullmatch(r'(PN|PV|FILE)=(".*")', line)
            if not match:
                continue
            key, value = match.groups()
            try:
                parts = shlex.split(value)
            except ValueError as exc:
                raise RuntimeError(f"Invalid BitBake {key} metadata") from exc
            if key in values or len(parts) != 1:
                raise RuntimeError(f"Ambiguous BitBake {key} metadata")
            values[key] = parts[0]
        return values
