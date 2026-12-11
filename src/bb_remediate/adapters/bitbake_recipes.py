"""Verify recipe ownership, versions and builds in a BitBake workspace."""

import re
import shlex
import shutil
from pathlib import Path

from bb_remediate.workspace import Workspace


class BitbakeRecipes:
    """Validate fixed-version requirements using the prepared BitBake tools."""

    def verify(
        self,
        workspace: Workspace,
        layer_path: Path,
        requirements: dict[str, list[str]],
        *,
        expected_versions: dict[str, str] | None = None,
    ) -> tuple[str, ...]:
        """Check recipe ownership and fixed versions, then build each recipe.

        Args:
            workspace: Prepared BitBake workspace.
            layer_path: Expected BitBake layer directory.
            requirements: Recipe names mapped to their minimum fixed versions.
            expected_versions: Optional reviewed exact versions per recipe.

        Returns:
            Version and build evidence.

        Raises:
            RuntimeError: If metadata, comparison, or a build cannot be verified.
        """
        executable = shutil.which("bitbake", path=workspace.env.get("PATH", ""))
        if executable is None:
            raise RuntimeError("BitBake executable is not available in the workspace")
        if not requirements or any(
            not versions or any(not version for version in versions)
            for versions in requirements.values()
        ):
            raise RuntimeError("Every recipe must have fixed-version requirements")
        if expected_versions is not None and set(expected_versions) != set(
            requirements
        ):
            raise RuntimeError("Reviewed versions must cover every recipe")
        lib_dir = Path(executable).resolve().parent.parent / "lib"
        evidence = []
        for recipe, minimums in sorted(requirements.items()):
            _, version = self.recipe_metadata(workspace, layer_path, recipe)
            if expected_versions is not None and version != expected_versions[recipe]:
                raise RuntimeError(
                    f"Recipe {recipe} does not match the reviewed version"
                )
            for minimum in minimums:
                self._verify_version(workspace, lib_dir, recipe, version, minimum)
            result = workspace.run(["bitbake", recipe], capture_output=True)
            if result.returncode:
                raise RuntimeError(f"BitBake build failed for {recipe}")
            evidence.append(f"{recipe}: {version}; build passed")
        return tuple(evidence)

    def recipe_metadata(
        self, workspace: Workspace, layer_path: Path, recipe: str
    ) -> tuple[Path, str]:
        """Resolve a recipe's source file and version within the expected layer.

        Args:
            workspace: Prepared BitBake workspace.
            layer_path: Expected BitBake layer directory.
            recipe: BitBake recipe name.

        Returns:
            Resolved recipe file and version.

        Raises:
            RuntimeError: If BitBake metadata is missing, ambiguous or mismatched.
        """
        result = workspace.run(["bitbake", "-e", recipe], capture_output=True)
        if result.returncode or not isinstance(result.stdout, str):
            raise RuntimeError(f"Unable to inspect BitBake metadata for {recipe}")
        metadata = _metadata(result.stdout)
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
        workspace: Workspace,
        lib_dir: Path,
        recipe: str,
        actual: str,
        minimum: str,
    ) -> None:
        command = [
            "python3",
            "-c",
            (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import bb.utils; print(bb.utils.vercmp_string(sys.argv[2], sys.argv[3]))"
            ),
            str(lib_dir),
            actual,
            minimum,
        ]
        result = workspace.run(command, capture_output=True)
        if result.returncode or not isinstance(result.stdout, str):
            raise RuntimeError(f"Unable to compare BitBake versions for {recipe}")
        try:
            comparison = int(result.stdout.strip())
        except ValueError as exc:
            raise RuntimeError(
                f"Invalid BitBake version comparison for {recipe}"
            ) from exc
        if comparison < 0:
            raise RuntimeError(f"Recipe {recipe} version {actual} is below {minimum}")


def _metadata(output: str) -> dict[str, str]:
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
