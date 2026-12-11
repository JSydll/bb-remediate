"""Resolve BitBake layers to repositories and product setup declarations."""

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.adapters.bitbake_layers import BitbakeLayers
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import (
    LayerSetup,
    LayerSetupNotFound,
)
from bb_remediate.adapters.layer_setup.bitbake_setup import BitbakeSetupConfig
from bb_remediate.adapters.layer_setup.kas import KasConfig
from bb_remediate.adapters.layer_setup.submodules import SubmoduleConfig
from bb_remediate.patching.patcher_config import LayerSetupConfig, LayerSetupType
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
        layer_path = layers[0].path.resolve()
        repo = self.git.repository_root(layer_path)
        if repo == workspace.root.resolve():
            raise RuntimeError(f"Layer {layer} belongs to the product repository")
        matches = self._find_setups(workspace, repo)
        if len(matches) != 1:
            raise RuntimeError(
                f"Layer {layer} has no unique supported setup declaration"
            )
        return LayerRepository(layer_path, repo, matches[0])

    def _find_setups(self, workspace: Workspace, repo: Path) -> list[LayerSetup]:
        root = workspace.root.resolve()
        try:
            kind = LayerSetupType(self.config.type)
        except ValueError as exc:
            raise RuntimeError(
                f"Unsupported layer setup type: {self.config.type}"
            ) from exc
        kas_work_dir = self._work_dir(
            root,
            self.config.work_dir or Path(workspace.env.get("KAS_WORK_DIR", str(root))),
        )
        bitbake_work_dir = self._work_dir(root, self.config.work_dir or root)
        matches: list[LayerSetup] = []
        if kind in {LayerSetupType.AUTO, LayerSetupType.SUBMODULES}:
            try:
                relative = repo.relative_to(root)
            except ValueError:
                relative = None
            if relative and self.git.has_submodule_definition(root, relative):
                adapter = SubmoduleConfig(self.git)
                adapter.get_declared_revision(root, repo)
                matches.append(adapter)
        candidates: list[LayerSetup] = []
        if kind == LayerSetupType.AUTO:
            paths = set(root.glob("kas*.yml")) | set(root.glob("kas*.yaml"))
            candidates.extend(
                KasConfig(self.git, path, kas_work_dir) for path in sorted(paths)
            )
            config = root / "config" / "config-upstream.json"
            if config.is_file():
                candidates.append(
                    BitbakeSetupConfig(self.git, config, bitbake_work_dir)
                )
        elif kind in {LayerSetupType.KAS, LayerSetupType.BITBAKE_SETUP}:
            if self.config.path is None:
                raise RuntimeError(f"{kind.value} setup requires a configuration path")
            path = self.config.path
            if not path.is_absolute():
                path = root / path
            if kind == LayerSetupType.KAS:
                candidates.append(KasConfig(self.git, path, kas_work_dir))
            else:
                candidates.append(BitbakeSetupConfig(self.git, path, bitbake_work_dir))
        elif kind != LayerSetupType.SUBMODULES:
            raise RuntimeError(f"Unsupported layer setup type: {kind.value}")
        for candidate in candidates:
            try:
                candidate.get_declared_revision(root, repo)
            except LayerSetupNotFound:
                continue
            matches.append(candidate)
        return matches

    @staticmethod
    def _work_dir(root: Path, path: Path) -> Path:
        return (path if path.is_absolute() else root / path).resolve()
