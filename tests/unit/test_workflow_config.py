"""Tests for workflow configuration."""

from dataclasses import fields
from pathlib import Path

import pytest
import yaml

from bb_remediate.adapters.agents import AgentCLIType
from bb_remediate.workflow_config import (
    AgentConfig,
    WorkflowConfig,
    direct_openai_url,
    load_workflow_config,
)


def test_load_config_resolves_yaml_paths_relative_to_config_file(
    tmp_path: Path,
) -> None:
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = config_dir / "workflow.yaml"
    config_path.write_text(
        """\
image_name: product-image
workspace_roots:
  - ../workspace
product_name: Example Product
product_variant: example-product-1.0
product_layer: ../workspace/meta-product
sbom_path: ../artifacts/product.spdx.json
product_context: ../config/product-context.json
bitbake_init_script: ../workspace/init-env
agent_config:
  provider: openai
  model: example-model
  base_url: null
  credential_env: TEST_API_KEY
""",
        encoding="utf-8",
    )

    config = load_workflow_config(config_path)

    assert config.image_name == "product-image"
    assert config.workspace_roots == [(tmp_path / "workspace").resolve()]
    assert config.product_layer == (tmp_path / "workspace/meta-product").resolve()
    assert config.sbom_path == (tmp_path / "artifacts/product.spdx.json").resolve()
    assert config.product_context == (config_dir / "product-context.json").resolve()
    assert config.remediation_records_dir == Path("remediation-records")
    assert config.state_dir == (config_dir / ".bb-remediate").resolve()
    assert config.agent_config == AgentConfig(
        provider="openai",
        model="example-model",
        base_url=None,
        credential_env="TEST_API_KEY",
    )


def test_example_config_loads(repository_root: Path) -> None:
    config = load_workflow_config(repository_root / "examples" / "workflow.yaml")

    assert config.image_name == "product-image"
    assert config.max_workers == 2
    assert config.agent_cli is AgentCLIType.COPILOT
    assert config.upstream_backport_trust is True


def test_load_config_accepts_explicit_upstream_backport_review(
    tmp_path: Path,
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
upstream_backport_trust: false
""",
        encoding="utf-8",
    )

    assert load_workflow_config(config_path).upstream_backport_trust is False


def test_workspace_paths_remain_relative_for_multiple_workspaces(
    tmp_path: Path,
) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(
        """\
image_name: product-image
workspace_roots: [workspace-a, workspace-b]
product_name: Example
product_variant: example-1
product_layer: meta-product
sbom_path: source.spdx.json
product_context: context.json
remediation_records_dir: records
bitbake_init_script: null
bitbake_build_dir: build
""",
        encoding="utf-8",
    )

    config = load_workflow_config(config_path)

    assert config.remediation_records_dir == Path("records")
    assert config.bitbake_build_dir == Path("build")
    assert [root / config.bitbake_build_dir for root in config.workspace_roots] == [
        tmp_path / "workspace-a/build",
        tmp_path / "workspace-b/build",
    ]


def test_load_config_keeps_build_sbom_path_relative_to_build_directory(
    tmp_path: Path,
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
build_sbom_path: tmp/deploy/images/product-image/image.spdx.json
""",
        encoding="utf-8",
    )

    config = load_workflow_config(config_path)

    assert config.build_sbom_path == Path(
        "tmp/deploy/images/product-image/image.spdx.json"
    )


def test_config_class_and_schema_follow_example_key_order(
    repository_root: Path,
) -> None:
    example_values = yaml.safe_load(
        (repository_root / "examples" / "workflow.yaml").read_text(encoding="utf-8")
    )
    schema_documents = list(
        yaml.safe_load_all(
            (
                repository_root
                / "src"
                / "bb_remediate"
                / "schema"
                / "workflow_config.yaml"
            ).read_text(encoding="utf-8")
        )
    )
    expected_order = list(example_values)
    config_order = [
        item.name for item in fields(WorkflowConfig) if item.name in example_values
    ]
    schema_order = [name for name in schema_documents[0] if name in example_values]

    assert config_order == expected_order
    assert schema_order == expected_order


@pytest.mark.parametrize(
    ("source", "expected_location"),
    [
        ("image_name: product-image\n", "workspace_roots"),
        (
            """\
image_name: product-image
workspace_roots: []
product_layer: layer
sbom_path: sbom.json
product_context: context.json
""",
            "workspace_roots",
        ),
        (
            """\
image_name: product-image
workspace_roots: [workspace]
product_layer: layer
sbom_path: sbom.json
product_context: context.json
max_workers: 0
""",
            "max_workers",
        ),
        (
            """\
image_name: product-image
workspace_roots: [workspace]
product_layer: layer
sbom_path: sbom.json
product_context: context.json
agent_cli: unsupported
""",
            "agent_cli",
        ),
        (
            """\
image_name: product-image
workspace_roots: [workspace]
product_layer: layer
sbom_path: sbom.json
product_context: context.json
unexpected_setting: true
""",
            "unexpected_setting",
        ),
        (
            """\
image_name: product-image
workspace_roots: [workspace]
product_layer: layer
sbom_path: sbom.json
product_context: context.json
agent_config:
  unexpected_setting: true
""",
            "unexpected_setting",
        ),
    ],
)
def test_load_config_rejects_values_that_do_not_match_schema(
    tmp_path: Path, source: str, expected_location: str
) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text(source, encoding="utf-8")

    with pytest.raises(ValueError, match=expected_location):
        load_workflow_config(config_path)


def test_load_config_rejects_non_mapping_yaml(tmp_path: Path) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text("- not\n- a mapping\n", encoding="utf-8")

    with pytest.raises(ValueError, match="workflow configuration"):
        load_workflow_config(config_path)


def test_direct_openai_url_normalizes_explicit_https_port() -> None:
    config = AgentConfig(
        provider="openai",
        model="gpt-common",
        base_url="https://API.OPENAI.COM:443/v1/",
    )

    assert direct_openai_url(config) == "https://api.openai.com/v1"


def test_load_config_reports_invalid_yaml(tmp_path: Path) -> None:
    config_path = tmp_path / "workflow.yaml"
    config_path.write_text("image_name: [unterminated\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid YAML workflow configuration"):
        load_workflow_config(config_path)
