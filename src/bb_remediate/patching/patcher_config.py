"""Configuration and priority selection for remediation patchers."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class UpstreamLayerPatcherConfig:
    """Layer-specific strategy availability and downstream fork ownership."""

    enabled: frozenset[str] | None = None
    fork: bool = False


@dataclass(frozen=True)
class LayerSetupConfig:
    """Optional setup selection and paths relative to each product worktree."""

    type: str = "auto"
    path: Path | None = None
    work_dir: Path | None = None


@dataclass(frozen=True)
class PatcherConfig:
    """Workflow-wide patcher availability and per-upstream-layer overrides."""

    strategies: frozenset[str] | None = None
    upstream_layers: dict[str, UpstreamLayerPatcherConfig] = field(default_factory=dict)
    layer_setup: LayerSetupConfig = field(default_factory=LayerSetupConfig)

    def is_enabled(self, strategy: str, layer: str | None = None) -> bool:
        """Return whether a strategy is enabled globally and for ``layer``.

        Args:
            strategy: Strategy name to check.
            layer: Optional upstream layer whose override is checked.

        Returns:
            Whether the strategy is enabled by global and layer settings.
        """
        globally_enabled = self.strategies is None or strategy in self.strategies
        layer_config = self.upstream_layers.get(layer) if layer is not None else None
        if layer_config is None or layer_config.enabled is None:
            return globally_enabled
        return strategy in layer_config.enabled

    def is_fork(self, layer: str) -> bool:
        """Return whether a layer is explicitly declared a writable fork.

        Args:
            layer: Layer to check.

        Returns:
            Whether the layer is configured as a fork.
        """
        layer_config = self.upstream_layers.get(layer)
        return layer_config.fork if layer_config is not None else False


def get_strategy_priority(*, has_fixed_version: bool) -> tuple[str, ...]:
    """Return remediation strategies in order of preference.

    Args:
        has_fixed_version: Whether vulnerability data identifies a fixed version.

    Returns:
        Strategy names ordered from highest to lowest priority.
    """
    return (
        (
            "recipe_version_update_cherrypick",
            "layer_revision_update",
            "package_upgrade",
        )
        if has_fixed_version
        else ("upstream_patch_backport", "custom_patch")
    )


def get_default_strategy(
    *,
    has_fixed_version: bool,
    layer: str,
    config: PatcherConfig,
    known_strategies: tuple[str, ...],
) -> str | None:
    """Choose the first enabled strategy in remediation-priority order.

    Args:
        has_fixed_version: Whether vulnerability data identifies a fixed version.
        layer: Upstream layer being remediated.
        config: Workflow patcher settings.
        known_strategies: Strategy names supported by the active patcher.

    Returns:
        First eligible strategy name, or ``None`` if none is available.
    """
    for strategy in get_strategy_priority(has_fixed_version=has_fixed_version):
        if strategy not in known_strategies or not config.is_enabled(strategy, layer):
            continue
        if strategy == "recipe_version_update_cherrypick" and not config.is_fork(
            layer
        ):
            continue
        return strategy
    return None


def parse_patcher_config(value: dict[str, Any]) -> PatcherConfig:
    """Build patching settings from validated workflow configuration values.

    Args:
        value: Validated patcher configuration mapping.

    Returns:
        Parsed global and per-layer patcher settings.

    """
    configured_strategies = value.get("strategies")
    strategy_settings = (
        frozenset(configured_strategies) if configured_strategies is not None else None
    )

    setup = value.get("layer_setup", {})
    setup_type = setup.get("type", "auto")
    setup_path = setup.get("path")
    if setup_type in {"kas", "bitbake-setup"} and not setup_path:
        raise ValueError(f"{setup_type} layer setup requires a configuration path")
    if setup_type in {"auto", "submodule"} and setup_path:
        raise ValueError(f"{setup_type} layer setup does not use a configuration path")
    layer_setup = LayerSetupConfig(
        type=setup_type,
        path=Path(setup_path) if setup_path else None,
        work_dir=Path(setup["work_dir"]) if setup.get("work_dir") else None,
    )
    upstream_layers = {}
    for layer, settings in value.get("upstream_layers", {}).items():
        configured_enabled = settings.get("enabled")
        enabled = (
            frozenset(configured_enabled) if configured_enabled is not None else None
        )
        upstream_layers[layer] = UpstreamLayerPatcherConfig(
            enabled=enabled,
            fork=settings.get("fork", False),
        )
    return PatcherConfig(
        strategies=strategy_settings,
        upstream_layers=upstream_layers,
        layer_setup=layer_setup,
    )
