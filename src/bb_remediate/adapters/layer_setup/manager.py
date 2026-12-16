"""Resolve and synchronize BitBake layer setup declarations."""

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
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


class LayerSetupManager:
    """Resolve and synchronize layer setups in a prepared workspace."""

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

    def synchronize(self, workspace: Workspace, layer: str) -> None:
        """Synchronize one layer checkout to its product declaration.

        Args:
            workspace: Prepared BitBake workspace.
            layer: BitBake layer name.

        Raises:
            RuntimeError: If the checkout, declaration, or remote is unsafe.
        """
        self._synchronize_repositories(workspace, [self.resolve(workspace, layer)])

    def synchronize_all(self, workspace: Workspace) -> None:
        """Synchronize all external layers after a product branch change.

        Args:
            workspace: Prepared BitBake workspace.

        Raises:
            RuntimeError: If any layer checkout or declaration is unsafe.
        """
        self._synchronize_repositories(workspace, self.resolve_all(workspace))

    def _synchronize_repositories(
        self, workspace: Workspace, repositories: list[LayerRepository]
    ) -> None:
        root = workspace.root.resolve()
        if any(not item.repo_path.is_relative_to(root) for item in repositories):
            raise RuntimeError(
                "Layer repositories must be isolated inside the workspace"
            )
        allowed = [item.repo_path.relative_to(root) for item in repositories]
        if not self.git.is_clean(root, allowed_paths=allowed, require_clean_index=True):
            raise RuntimeError("Product worktree has unrelated changes")
        if any(not self.git.is_clean(item.repo_path) for item in repositories):
            raise RuntimeError("A layer worktree has uncommitted changes")
        for repository in repositories:
            repository.setup.synchronize(root, repository.repo_path)
        for repository in repositories:
            repository.setup.validate_base(root, repository.repo_path)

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
