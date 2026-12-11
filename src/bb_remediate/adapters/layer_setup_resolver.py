"""Resolve BitBake layers to repositories and product setup declarations."""

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.adapters.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.bitbake_setup import BitbakeSetup
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.kas_layer_setup import KasLayerSetup
from bb_remediate.adapters.layer_setup import (
    LayerSetup,
    LayerSetupNotFound,
    SubmoduleLayerSetup,
)
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.workspace import Workspace


@dataclass(frozen=True)
class LayerRepository:
    """A BitBake layer, its Git worktree and its product setup."""

    layer_path: Path
    repo_path: Path
    setup: LayerSetup


class LayerSetupResolver:
    """Locate a layer's unique setup declaration in a prepared workspace."""

    def __init__(
        self, git: GitClient, bitbake_layers: BitbakeLayers, config: LayerSetupConfig
    ) -> None:
        self.git = git
        self.bitbake_layers = bitbake_layers
        self.config = config

    def resolve(self, workspace: Workspace, layer: str) -> LayerRepository:
        """Resolve a layer name to its repository and one supported setup.

        Args:
            workspace: Prepared BitBake workspace.
            layer: Exact name reported by ``bitbake-layers show-layers``.

        Returns:
            Layer directory, containing Git worktree and matching setup.

        Raises:
            RuntimeError: If the layer or setup is missing, unsafe or ambiguous.
        """
        layers = [
            item
            for item in self.bitbake_layers.show_layers(workspace)
            if item.name == layer
        ]
        if len(layers) != 1:
            raise RuntimeError(f"BitBake layer {layer} is missing or ambiguous")
        return self._resolve_layer(workspace, layers[0])

    def resolve_all(self, workspace: Workspace) -> list[LayerRepository]:
        """Resolve every external layer repository in the workspace.

        Product-owned layers are skipped, and layers in one repository share a
        single result. Unrecognized or ambiguous setups are rejected.

        Args:
            workspace: Prepared BitBake workspace.

        Returns:
            One result per external layer repository.

        Raises:
            RuntimeError: If a layer or setup cannot be safely resolved.
        """
        layers = self.bitbake_layers.show_layers(workspace)
        if not layers or len({layer.name for layer in layers}) != len(layers):
            raise RuntimeError("BitBake layer names are ambiguous")
        repositories = []
        seen: set[Path] = set()
        for layer in layers:
            repo = self.git.repository_root(layer.path)
            if repo == workspace.root.resolve() or repo in seen:
                continue
            repositories.append(self._resolve_layer(workspace, layer))
            seen.add(repo)
        return repositories

    def _resolve_layer(self, workspace: Workspace, layer: LayerInfo) -> LayerRepository:
        layer_path = layer.path.resolve()
        repo = self.git.repository_root(layer_path)
        if repo == workspace.root.resolve():
            raise RuntimeError(f"Layer {layer.name} belongs to the product repository")
        matches = self._find_setups(workspace, repo)
        if len(matches) != 1:
            raise RuntimeError(
                f"Layer {layer.name} has no unique supported setup declaration"
            )
        return LayerRepository(layer_path, repo, matches[0])

    def _find_setups(self, workspace: Workspace, repo: Path) -> list[LayerSetup]:
        root = workspace.root.resolve()
        kind = self.config.type
        kas_work_dir = self._work_dir(
            root,
            self.config.work_dir or Path(workspace.env.get("KAS_WORK_DIR", str(root))),
        )
        bitbake_work_dir = self._work_dir(root, self.config.work_dir or root)
        matches: list[LayerSetup] = []
        if kind in {"auto", "submodule"}:
            try:
                relative = repo.relative_to(root)
            except ValueError:
                relative = None
            if relative and self.git.has_submodule_definition(root, relative):
                adapter = SubmoduleLayerSetup(self.git)
                adapter.declared_revision(root, repo)
                matches.append(adapter)
        candidates: list[LayerSetup] = []
        if kind == "auto":
            paths = set(root.glob("kas*.yml")) | set(root.glob("kas*.yaml"))
            candidates.extend(
                KasLayerSetup(self.git, path, kas_work_dir) for path in sorted(paths)
            )
            config = root / "config" / "config-upstream.json"
            if config.is_file():
                candidates.append(BitbakeSetup(self.git, config, bitbake_work_dir))
        elif kind in {"kas", "bitbake-setup"}:
            if self.config.path is None:
                raise RuntimeError(f"{kind} setup requires a configuration path")
            path = self.config.path
            if not path.is_absolute():
                path = root / path
            if kind == "kas":
                candidates.append(KasLayerSetup(self.git, path, kas_work_dir))
            else:
                candidates.append(BitbakeSetup(self.git, path, bitbake_work_dir))
        elif kind != "submodule":
            raise RuntimeError(f"Unsupported layer setup type: {kind}")
        for candidate in candidates:
            try:
                candidate.declared_revision(root, repo)
            except LayerSetupNotFound:
                continue
            matches.append(candidate)
        return matches

    @staticmethod
    def _work_dir(root: Path, path: Path) -> Path:
        return (path if path.is_absolute() else root / path).resolve()
