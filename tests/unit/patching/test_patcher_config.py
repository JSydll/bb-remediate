from pathlib import Path
from textwrap import indent
from typing import Any

import pytest
import yaml

from bb_remediate.patching.patcher_config import (
    LayerSetupType,
    PatcherConfig,
    PatcherStrategy,
    UpstreamLayerPatcherConfig,
    get_default_strategy,
    parse_patcher_config,
)
from bb_remediate.workflow_config import load_workflow_config


def test_load_config_parses_exact_per_layer_patch_settings(tmp_path: Path) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(
        """\
image_name: product-image
workspace_roots: [workspace]
product_name: Example
product_variant: example-1
product_layer: meta-product
sbom_path: source.spdx.json
product_context: context.json
bitbake_init_script: null
patching:
  strategies: [recipe_version_update_cherrypick]
  upstream_layers:
    meta-oe:
      writable: true
      downstream_branch: stable
      upstream_branch: scarthgap
      enabled: [layer_revision_update]
""",
        encoding="utf-8",
    )

    config = load_workflow_config(config_path).patcher_config

    assert config.strategies == frozenset({PatcherStrategy.RECIPE_CHERRY_PICK})
    assert config.is_enabled(PatcherStrategy.RECIPE_CHERRY_PICK)
    assert not config.is_enabled(PatcherStrategy.PACKAGE_UPGRADE)
    assert config.is_enabled(PatcherStrategy.LAYER_REVISION_UPDATE, "meta-oe")
    assert not config.is_enabled(PatcherStrategy.RECIPE_CHERRY_PICK, "meta-oe")
    assert config.is_enabled(PatcherStrategy.RECIPE_CHERRY_PICK, "meta-networking")
    assert config.is_writable("meta-oe")
    assert config.upstream_layers["meta-oe"].downstream_branch == "stable"
    assert config.upstream_layers["meta-oe"].upstream_branch == "scarthgap"
    assert not config.is_writable("meta-networking")


def test_patching_config_defaults_all_strategies_enabled() -> None:
    config = PatcherConfig()

    assert config.strategies is None
    assert config.layer_setup.type is LayerSetupType.AUTO
    assert config.is_enabled(PatcherStrategy.RECIPE_CHERRY_PICK)
    assert config.is_enabled(PatcherStrategy.LAYER_REVISION_UPDATE)
    assert config.is_enabled(PatcherStrategy.PACKAGE_UPGRADE)
    assert config.upstream_layers == {}
    assert not UpstreamLayerPatcherConfig().writable


def test_layer_config_rejects_invalid_strategy_on_construction() -> None:
    invalid: Any = frozenset({"typo"})
    with pytest.raises(ValueError, match="typo"):
        UpstreamLayerPatcherConfig(enabled=invalid)


def test_patching_config_parses_explicit_layer_setup() -> None:
    config = parse_patcher_config(
        {
            "layer_setup": {
                "type": "kas",
                "path": "config/kas.yml",
                "work_dir": "sources",
            }
        }
    )
    assert config.layer_setup.type is LayerSetupType.KAS
    assert config.layer_setup.path == Path("config/kas.yml")
    assert config.layer_setup.work_dir == Path("sources")


def test_patching_config_parses_plural_submodules_type() -> None:
    config = parse_patcher_config({"layer_setup": {"type": "submodules"}})

    assert config.layer_setup.type is LayerSetupType.SUBMODULES


@pytest.mark.parametrize(
    "setup",
    [
        {"type": "kas"},
        {"type": "bitbake-setup"},
        {"type": "submodules", "path": "config.yml"},
    ],
)
def test_patching_config_rejects_incomplete_layer_setup(setup: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="configuration path"):
        parse_patcher_config({"layer_setup": setup})


def test_empty_strategy_list_disables_all_strategies() -> None:
    config = PatcherConfig(strategies=frozenset())

    assert not config.is_enabled(PatcherStrategy.RECIPE_CHERRY_PICK)
    assert not config.is_enabled(PatcherStrategy.LAYER_REVISION_UPDATE)


@pytest.mark.parametrize(
    ("has_fixed_version", "config", "expected"),
    [
        (
            True,
            PatcherConfig(
                strategies=frozenset(
                    {
                        PatcherStrategy.RECIPE_CHERRY_PICK,
                        PatcherStrategy.LAYER_REVISION_UPDATE,
                    }
                ),
                upstream_layers={
                    "meta-oe": UpstreamLayerPatcherConfig(
                        enabled=frozenset({PatcherStrategy.LAYER_REVISION_UPDATE}),
                    )
                },
            ),
            PatcherStrategy.LAYER_REVISION_UPDATE,
        ),
        (
            True,
            PatcherConfig(
                strategies=frozenset(
                    {
                        PatcherStrategy.RECIPE_CHERRY_PICK,
                        PatcherStrategy.PACKAGE_UPGRADE,
                    }
                )
            ),
            PatcherStrategy.PACKAGE_UPGRADE,
        ),
        (
            False,
            PatcherConfig(strategies=frozenset({PatcherStrategy.CUSTOM_PATCH})),
            PatcherStrategy.CUSTOM_PATCH,
        ),
    ],
)
def test_default_strategy_uses_priority_after_applying_layer_disables(
    has_fixed_version: bool,
    config: PatcherConfig,
    expected: PatcherStrategy,
) -> None:
    strategy = get_default_strategy(
        has_fixed_version=has_fixed_version,
        layer="meta-oe",
        config=config,
        known_strategies=(
            PatcherStrategy.RECIPE_CHERRY_PICK,
            PatcherStrategy.LAYER_REVISION_UPDATE,
            PatcherStrategy.PACKAGE_UPGRADE,
            PatcherStrategy.UPSTREAM_PATCH_BACKPORT,
            PatcherStrategy.CUSTOM_PATCH,
        ),
    )

    assert strategy is expected


def test_default_strategy_skips_cherry_pick_without_writable_destination() -> None:
    strategy = get_default_strategy(
        has_fixed_version=True,
        layer="meta-oe",
        config=PatcherConfig(),
        known_strategies=(
            PatcherStrategy.RECIPE_CHERRY_PICK,
            PatcherStrategy.LAYER_REVISION_UPDATE,
            PatcherStrategy.PACKAGE_UPGRADE,
        ),
    )

    assert strategy is PatcherStrategy.LAYER_REVISION_UPDATE


def test_default_strategy_prefers_cherry_pick_for_writable_destination() -> None:
    config = PatcherConfig(
        upstream_layers={"meta-oe": UpstreamLayerPatcherConfig(writable=True)}
    )
    assert (
        get_default_strategy(
            has_fixed_version=True,
            layer="meta-oe",
            config=config,
            known_strategies=(
                PatcherStrategy.RECIPE_CHERRY_PICK,
                PatcherStrategy.LAYER_REVISION_UPDATE,
            ),
        )
        is PatcherStrategy.RECIPE_CHERRY_PICK
    )
    assert (
        get_default_strategy(
            has_fixed_version=True,
            layer="meta-other",
            config=config,
            known_strategies=(
                PatcherStrategy.RECIPE_CHERRY_PICK,
                PatcherStrategy.LAYER_REVISION_UPDATE,
            ),
        )
        is PatcherStrategy.LAYER_REVISION_UPDATE
    )


@pytest.mark.parametrize(
    ("patching", "message"),
    [
        ({"strategies": ["typo"]}, "typo"),
        ({"community_layers": {"meta-oe": {}}}, "community_layers"),
        (
            {"upstream_layers": {"meta-oe": {"fork": True}}},
            "fork",
        ),
        (
            {"upstream_layers": {"meta-oe": {"writable": "not-a-boolean"}}},
            "not-a-boolean",
        ),
        (
            {"upstream_layers": {"meta-oe": {"enabled": ["typo"]}}},
            "typo",
        ),
    ],
)
def test_load_config_rejects_invalid_patching_settings(
    tmp_path: Path,
    patching: dict[str, object],
    message: str,
) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(
        """\
image_name: product-image
workspace_roots: [workspace]
product_name: Example
product_variant: example-1
product_layer: meta-product
sbom_path: source.spdx.json
product_context: context.json
bitbake_init_script: null
"""
        + "patching:\n"
        + indent(yaml.safe_dump(patching, sort_keys=False), "  "),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=message):
        load_workflow_config(config_path)


def test_parse_patching_config_converts_lists_to_frozensets() -> None:
    config = parse_patcher_config(
        {
            "strategies": ["layer_revision_update"],
            "upstream_layers": {
                "meta-oe": {"enabled": ["package_upgrade"]},
            },
        }
    )

    assert config.strategies == frozenset({"layer_revision_update"})
    assert config.upstream_layers["meta-oe"].enabled == frozenset({"package_upgrade"})
