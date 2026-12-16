"""Discover the layers enabled in a prepared BitBake workspace."""

import re
from dataclasses import dataclass
from pathlib import Path

from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class LayerInfo:
    """A layer reported by BitBake, its directory and its priority."""

    name: str
    path: Path
    priority: int


class BitbakeLayers:
    """Inspect layers through the prepared BitBake environment."""

    def show_layers(self, workspace: Workspace) -> list[LayerInfo]:
        """Return the layers and paths reported by ``bitbake-layers``.

        Args:
            workspace: Prepared BitBake workspace.

        Returns:
            Layers in the order reported by BitBake.

        Raises:
            RuntimeError: If the command fails or its output is malformed.
        """
        result = workspace.run(["bitbake-layers", "show-layers"], capture_output=True)
        if result.returncode:
            raise RuntimeError(
                f"Unable to list BitBake layers: {result.stderr.strip()}"
            )
        if not isinstance(result.stdout, str):
            raise TypeError("Expected text from BitBake layer listing")
        lines = result.stdout.splitlines()
        header = next(
            (
                i
                for i, line in enumerate(lines)
                if line.split() == ["layer", "path", "priority"]
            ),
            None,
        )
        if header is None:
            raise RuntimeError("BitBake layer listing has no recognizable header")
        layers = []
        for line in lines[header + 1 :]:
            if not line.strip() or re.fullmatch(r"\s*[-=]+\s*", line):
                continue
            match = re.fullmatch(r"\s*(\S+)\s+(.+?)\s+(\d+)\s*", line)
            if not match:
                raise RuntimeError(f"Malformed BitBake layer listing: {line}")
            name, path, priority = match.groups()
            layer_path = Path(path)
            if not layer_path.is_absolute():
                layer_path = workspace.build_dir / layer_path
            layers.append(LayerInfo(name, layer_path.resolve(), int(priority)))
        return layers
