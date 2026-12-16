from pathlib import Path
from textwrap import indent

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
      enabled: [layer_revision_update]
""",
        encoding="utf-8",
    )

    config = load_workflow_config(config_path).patcher_config

    assert config.strategies == frozenset({PatcherStrategy.RECIPE_CHERRY_PICK})
    assert config.is_enabled("recipe_version_update_cherrypick")
    assert not config.is_enabled("package_upgrade")
    assert config.is_enabled("layer_revision_update", "meta-oe")
    assert not config.is_enabled("recipe_version_update_cherrypick", "meta-oe")
    assert config.is_enabled("recipe_version_update_cherrypick", "meta-networking")
    assert config.is_writable("meta-oe")
    assert not config.is_writable("meta-networking")


def test_patching_config_defaults_all_strategies_enabled() -> None:
    config = PatcherConfig()

    assert config.strategies is None
    assert config.layer_setup.type is LayerSetupType.AUTO
    assert config.is_enabled("recipe_version_update_cherrypick")
    assert config.is_enabled("layer_revision_update")
    assert config.is_enabled("package_upgrade")
    assert config.upstream_layers == {}
    assert not UpstreamLayerPatcherConfig().writable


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

    assert not config.is_enabled("recipe_version_update_cherrypick")
    assert not config.is_enabled("layer_revision_update")


@pytest.mark.parametrize(
    ("has_fixed_version", "config", "expected"),
    [
        (
            True,
            PatcherConfig(
                strategies=frozenset(
                    {"recipe_version_update_cherrypick", "layer_revision_update"}
                ),
                upstream_layers={
                    "meta-oe": UpstreamLayerPatcherConfig(
                        enabled=frozenset({"layer_revision_update"}),
                    )
                },
            ),
            "layer_revision_update",
        ),
        (
            True,
            PatcherConfig(
                strategies=frozenset(
                    {"recipe_version_update_cherrypick", "package_upgrade"}
                )
            ),
            "package_upgrade",
        ),
        (
            False,
            PatcherConfig(strategies=frozenset({"custom_patch"})),
            "custom_patch",
        ),
    ],
)
def test_default_strategy_uses_priority_after_applying_layer_disables(
    has_fixed_version: bool,
    config: PatcherConfig,
    expected: str,
) -> None:
    strategy = get_default_strategy(
        has_fixed_version=has_fixed_version,
        layer="meta-oe",
        config=config,
        known_strategies=(
            "recipe_version_update_cherrypick",
            "layer_revision_update",
            "package_upgrade",
            "upstream_patch_backport",
            "custom_patch",
        ),
    )

    assert strategy == expected


def test_default_strategy_skips_cherry_pick_without_writable_destination() -> None:
    strategy = get_default_strategy(
        has_fixed_version=True,
        layer="meta-oe",
        config=PatcherConfig(),
        known_strategies=(
            "recipe_version_update_cherrypick",
            "layer_revision_update",
            "package_upgrade",
        ),
    )

    assert strategy == "layer_revision_update"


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
                "recipe_version_update_cherrypick",
                "layer_revision_update",
            ),
        )
        == "recipe_version_update_cherrypick"
    )
    assert (
        get_default_strategy(
            has_fixed_version=True,
            layer="meta-other",
            config=config,
            known_strategies=(
                "recipe_version_update_cherrypick",
                "layer_revision_update",
            ),
        )
        == "layer_revision_update"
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
