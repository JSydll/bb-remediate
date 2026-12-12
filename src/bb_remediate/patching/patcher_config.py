import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True)
class UpstreamLayerPatcherConfig:
    """Layer-specific strategy availability and downstream fork destination."""

    enabled: frozenset[str] | None = None
    fork_url: str | None = None


@dataclass(frozen=True)
class PatcherConfig:
    """Workflow-wide patcher availability and per-upstream-layer overrides."""

    strategies: frozenset[str] | None = None
    upstream_layers: dict[str, UpstreamLayerPatcherConfig] = field(default_factory=dict)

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

    def fork_url(self, layer: str) -> str | None:
        """Return the fork URL configured for exactly one layer.

        Args:
            layer: Upstream layer whose fork URL is requested.

        Returns:
            Configured fork URL, or ``None`` if the layer has no override.
        """
        layer_config = self.upstream_layers.get(layer)
        return layer_config.fork_url if layer_config is not None else None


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
        if strategy == "recipe_version_update_cherrypick" and not config.fork_url(
            layer
        ):
            continue
        return strategy
    return None


def get_next_strategy(strategy: str, layer: str, config: PatcherConfig) -> str | None:
    """Return the next enabled strategy after the failed strategy.

    Args:
        strategy: Previously approved strategy.
        layer: Layer being remediated.
        config: Workflow patcher settings.

    Returns:
        The next eligible strategy, or ``None`` if there is none.
    """
    priority = get_strategy_priority(has_fixed_version=True) + get_strategy_priority(
        has_fixed_version=False
    )
    if strategy not in priority:
        return None
    for candidate in priority[priority.index(strategy) + 1 :]:
        if not config.is_enabled(candidate, layer):
            continue
        return candidate
    return None


def parse_patcher_config(value: dict[str, Any]) -> PatcherConfig:
    """Build patching settings from validated workflow configuration values.

    Args:
        value: Validated patcher configuration mapping.

    Returns:
        Parsed global and per-layer patcher settings.

    Raises:
        ValueError: If a configured fork URL is empty or not a Git remote URL.
    """
    configured_strategies = value.get("strategies")
    strategy_settings = (
        frozenset(configured_strategies) if configured_strategies is not None else None
    )

    upstream_layers = {}
    for layer, settings in value.get("upstream_layers", {}).items():
        configured_enabled = settings.get("enabled")
        enabled = (
            frozenset(configured_enabled) if configured_enabled is not None else None
        )
        fork_url = settings.get("fork_url")
        if fork_url is not None:
            fork_url = fork_url.strip()
            if not fork_url:
                raise ValueError(f"Fork URL for layer {layer} must not be empty")
            if not _is_git_remote_url(fork_url):
                raise ValueError(f"Fork URL for layer {layer} must be a Git remote URL")
        upstream_layers[layer] = UpstreamLayerPatcherConfig(
            enabled=enabled,
            fork_url=fork_url,
        )
    return PatcherConfig(
        strategies=strategy_settings,
        upstream_layers=upstream_layers,
    )


def _is_git_remote_url(value: str) -> bool:
    parsed_url = urlsplit(value)
    if parsed_url.scheme in {"git", "http", "https", "ssh"}:
        return bool(parsed_url.hostname)
    return bool(re.fullmatch(r"(?:[^@:/\s]+@)?[^:/\s]+:.+", value))
