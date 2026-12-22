import json
import logging
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import Mock, call

import pytest
import yaml

from bb_remediate.assessment.remediation_records import (
    load_record_contents,
    package_record_from_payload,
    persist_records,
)
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks.assessment_task_factory import AssessmentTaskFactory
from bb_remediate.tasks.layer_task_factory import LayerTaskFactory
from bb_remediate.tasks.patch_task_factory import PatchTaskFactory
from bb_remediate.tasks.spdx import load_sbom_findings
from bb_remediate.workflow_config import WorkflowConfig


def make_config(root: Path) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[root],
        product_layer=Path("meta-product"),
        sbom_path=root / "sbom.spdx.json",
        product_context=Path("context.json"),
        product_name="test-product",
        product_variant="test-variant",
    )


def write_sbom(path: Path) -> None:
    path.write_text(
        json.dumps(
            {
                "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
                "@graph": [
                    {
                        "type": "CreationInfo",
                        "@id": "_:ci",
                        "created": "2026-01-01T00:00:00Z",
                        "createdBy": ["https://example.com/tool"],
                        "specVersion": "3.0.1",
                    },
                    {
                        "type": "software_Package",
                        "spdxId": "https://example.com/package/demo",
                        "creationInfo": "_:ci",
                        "name": "demo",
                        "software_packageUrl": "pkg:yocto/core/demo@1.2",
                        "software_packageVersion": "1.2",
                    },
                    *[
                        {
                            "type": "security_Vulnerability",
                            "spdxId": f"https://example.com/vulnerability/{identifier}",
                            "creationInfo": "_:ci",
                            "externalIdentifier": [
                                {
                                    "type": "ExternalIdentifier",
                                    "externalIdentifierType": "cve",
                                    "identifier": identifier,
                                }
                            ],
                        }
                        for identifier in (
                            "CVE-2025-0001",
                            "CVE-2025-0002",
                            "CVE-2025-0003",
                        )
                    ],
                    {
                        "type": "Relationship",
                        "spdxId": "https://example.com/relationship/vulnerabilities",
                        "creationInfo": "_:ci",
                        "from": "https://example.com/package/demo",
                        "relationshipType": "hasAssociatedVulnerability",
                        "to": [
                            "https://example.com/vulnerability/CVE-2025-0001",
                            "https://example.com/vulnerability/CVE-2025-0002",
                            "https://example.com/vulnerability/CVE-2025-0003",
                        ],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )


def package_record(identifier: str, *, status: str | None = None) -> dict[str, object]:
    return {
        "vulnerability_id": identifier,
        "recipe": "demo",
        "layer": "core",
        "current_version": "1.2",
        "first_fixed_version": "1.3",
        "summary": f"Finding {identifier}",
        "affected_sources": [],
        "recommendation_rationale": "Upgrade",
        "threat_model_context": "Product context",
        "strategy": "layer_revision_update",
        "severity": "HIGH",
        "assessment_status": status,
    }


def test_spdx3_findings_extract_package_and_vulnerability_data(
    tmp_path: Path,
) -> None:
    sbom_path = tmp_path / "sbom.spdx.json"
    write_sbom(sbom_path)

    findings = load_sbom_findings(sbom_path)

    assert [
        (finding.layer, finding.recipe, finding.vulnerability_id)
        for finding in findings
    ] == [
        ("core", "demo", "CVE-2025-0001"),
        ("core", "demo", "CVE-2025-0002"),
        ("core", "demo", "CVE-2025-0003"),
    ]
    assert {finding.current_version for finding in findings} == {"1.2"}


def test_assessment_tasks_exclude_findings_from_open_proposals(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    manager = Mock()
    manager.integration_workspace = tmp_path
    manager.git.list_branches.return_value = ["bb-remediate/assessment/local"]
    manager.git.list_remote_branches.return_value = ["bb-remediate/assessment/open"]
    manager.git.fetch_ref.return_value = True
    proposals = {
        "origin/main": package_record("CVE-2025-0001"),
        "origin/bb-remediate/assessment/open": package_record("CVE-2025-0002"),
    }
    record_paths = {
        "origin/main": Path("remediation-records/approved.yaml"),
        "origin/bb-remediate/assessment/open": Path("remediation-records/open.yml"),
    }
    manager.git.list_files_at_ref.side_effect = (
        lambda _workspace, reference, _directory: [record_paths[reference]]
    )
    manager.git.read_file_at_ref.side_effect = lambda _workspace, reference, _path: (
        yaml.safe_dump(proposals[reference])
    )
    pull_requests = Mock()
    pull_requests.list_open.return_value = {
        "https://example.test/pull/42": "bb-remediate/assessment/open"
    }

    tasks = AssessmentTaskFactory(
        config,
        manager,
        pull_requests,
    ).create_assessment_tasks()

    assert len(tasks) == 1
    assert tasks[0].name == "demo"
    assert list(tasks[0].records) == ["CVE-2025-0003"]
    assert manager.git.fetch_ref.call_args_list == [
        call(tmp_path, "main"),
        call(tmp_path, "bb-remediate/assessment/open"),
    ]
    manager.git.list_branches.assert_not_called()


@pytest.mark.parametrize("extension", [".yaml", ".yml"])
def test_patch_and_layer_factories_load_record_formats(
    tmp_path: Path,
    extension: str,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    persisted = package_record("CVE-2025-0001", status="affected")
    record_path = record_dir / f"demo-CVE-2025-0001{extension}"
    serialized = yaml.safe_dump(persisted)
    record_path.write_text(serialized, encoding="utf-8")
    layer_record_path = record_dir / "layer-core.yaml"
    layer_record_path.write_text(
        yaml.safe_dump(
            {
                "layer": "core",
                "current_revision": "old",
                "recommended_revision": "new",
                "rationale": "Provides the fix",
                "side_effects": "None known",
                "affected_vulnerabilities": ["CVE-2025-0001"],
            }
        ),
        encoding="utf-8",
    )

    patch_tasks = PatchTaskFactory(config, tmp_path).create_patch_tasks()

    assert len(patch_tasks) == 1
    assert patch_tasks[0].records["CVE-2025-0001"].assessment_status == "affected"

    layer_tasks = LayerTaskFactory(config, tmp_path).create_layer_tasks(patch_tasks)

    assert len(layer_tasks) == 1
    assert layer_tasks[0].name == "core"
    assert (
        layer_tasks[0]
        .package_tasks[0]
        .get_revision_records()["CVE-2025-0001"]
        .first_fixed_version
        == "1.3"
    )
    assert layer_tasks[0].remediation_record is not None
    assert layer_tasks[0].remediation_record.recommended_revision == "new"


def test_reviewed_manual_fixed_version_drives_revision_task(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    directory = tmp_path / "remediation-records"
    directory.mkdir()
    path = directory / "demo-CVE-2025-0001.yaml"
    proposed = package_record("CVE-2025-0001", status="affected")
    proposed["first_fixed_version"] = ""
    proposed["strategy"] = "upstream_patch_backport"
    path.write_text(yaml.safe_dump(proposed))
    reviewed = yaml.safe_load(path.read_text())
    reviewed["first_fixed_version"] = "1.4"
    reviewed["strategy"] = "package_upgrade"
    path.write_text(yaml.safe_dump(reviewed))

    packages = PatchTaskFactory(config, tmp_path).create_patch_tasks()
    layers = LayerTaskFactory(config, tmp_path).create_layer_tasks(packages)

    record = layers[0].package_tasks[0].get_revision_records()["CVE-2025-0001"]
    assert record.first_fixed_version == "1.4"
    assert record.strategy == "package_upgrade"


@pytest.mark.parametrize("kind", ["duplicate", "symlink"])
def test_ambiguous_package_records_are_rejected(tmp_path: Path, kind: str) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    directory = tmp_path / "remediation-records"
    directory.mkdir()
    path = directory / "demo.yaml"
    payload = package_record("CVE-2025-0001", status="affected")
    path.write_text(yaml.safe_dump(payload))
    if kind == "duplicate":
        payload["assessment_status"] = "not_affected"
        (directory / "duplicate.yaml").write_text(yaml.safe_dump(payload))
    elif kind == "symlink":
        (directory / "link.yaml").symlink_to(path)

    factory = PatchTaskFactory(config, tmp_path)
    if kind == "duplicate":
        assert factory.create_patch_tasks() == []
    else:
        with pytest.raises(ValueError, match="symlink"):
            factory.create_patch_tasks()


def test_legacy_embedded_source_path_does_not_override_actual_path(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    directory = tmp_path / "remediation-records"
    directory.mkdir()
    payload = package_record("CVE-2025-0001", status="affected")
    payload["source_path"] = "remediation-records/old-name.yaml"
    (directory / "renamed.yaml").write_text(yaml.safe_dump(payload))

    task = PatchTaskFactory(config, tmp_path).create_patch_tasks()[0]
    assert task.records["CVE-2025-0001"].source_path == Path(
        "remediation-records/renamed.yaml"
    )


def test_package_record_schema_rejects_invalid_yaml_payload() -> None:
    with pytest.raises(ValueError, match="Invalid remediation record"):
        package_record_from_payload(
            {"vulnerability_id": "CVE-2025-0001", "affected_sources": "not a list"},
            Path("remediation-records/invalid.yaml"),
        )


@pytest.mark.parametrize("record_version", ["", "1.1"])
def test_patch_factory_skips_missing_or_stale_package_versions(
    tmp_path: Path, record_version: str
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    payload = package_record("CVE-2025-0001", status="affected")
    payload["current_version"] = record_version
    (record_dir / "demo-CVE-2025-0001.yaml").write_text(
        yaml.safe_dump(payload),
        encoding="utf-8",
    )

    assert PatchTaskFactory(config, tmp_path).create_patch_tasks() == []


def test_package_record_schema_rejects_non_mapping_root() -> None:
    with pytest.raises(ValueError, match="Invalid remediation record"):
        package_record_from_payload(
            [],
            Path("remediation-records/invalid.yaml"),
        )


@pytest.mark.parametrize("value", ["unknown", "unspecified"])
def test_package_record_rejects_invalid_strategy(value: str) -> None:
    payload = package_record("CVE-2025-0001")
    payload["strategy"] = value
    with pytest.raises(ValueError, match="Invalid remediation record"):
        package_record_from_payload(payload, Path("invalid.yaml"))


@pytest.mark.parametrize("strategy", list(PatcherStrategy))
def test_package_record_accepts_supported_strategy(strategy: PatcherStrategy) -> None:
    payload = package_record("CVE-2025-0001")
    payload["strategy"] = strategy.value
    assert (
        package_record_from_payload(payload, Path("record.yaml")).strategy is strategy
    )


def test_record_strategy_normalization_and_mutation() -> None:
    payload = package_record("CVE-2025-0001")
    record = package_record_from_payload(payload, Path("record.yaml"))
    assert record.strategy is PatcherStrategy.LAYER_REVISION_UPDATE
    invalid: Any = "unknown"
    with pytest.raises(ValueError, match="unknown"):
        replace(record, strategy=invalid)
    valid: Any = "custom_patch"
    record.strategy = valid
    assert record.strategy is PatcherStrategy.CUSTOM_PATCH
    with pytest.raises(ValueError, match="unknown"):
        record.strategy = invalid
    assert record.strategy is PatcherStrategy.CUSTOM_PATCH
    record.strategy = None
    assert record.strategy is None


def test_unassigned_strategy_round_trips_as_empty_string(tmp_path: Path) -> None:
    payload = package_record("CVE-2025-0001")
    payload["strategy"] = ""
    record = package_record_from_payload(payload, Path("record.yaml"))
    assert record.strategy is None

    paths = persist_records(
        make_config(tmp_path),
        tmp_path,
        [(record, "record.yaml")],
        logging.getLogger(__name__),
    )
    assert paths == [Path("remediation-records/record.yaml")]
    written = yaml.safe_load((tmp_path / paths[0]).read_text())
    assert written["strategy"] == ""
    assert package_record_from_payload(written, paths[0]).strategy is None


def test_patch_factory_skips_affected_record_without_strategy(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    payload = package_record("CVE-2025-0001", status="affected")
    payload["strategy"] = ""
    (record_dir / "record.yaml").write_text(yaml.safe_dump(payload))

    assert PatchTaskFactory(config, tmp_path).create_patch_tasks() == []
    assert "without a strategy" in caplog.text


def test_package_record_loads_reviewed_cherry_pick_details() -> None:
    payload = package_record("CVE-2025-0001", status="affected")
    payload.update(
        cherry_pick_commit="a" * 40,
        cherry_pick_target_version="1.3",
        cherry_pick_paths=["recipes-demo/demo/demo_1.3.bb"],
    )
    record = package_record_from_payload(payload, Path("record.yaml"))
    assert record.cherry_pick_commit == "a" * 40
    assert record.cherry_pick_target_version == "1.3"
    assert record.cherry_pick_paths == ["recipes-demo/demo/demo_1.3.bb"]


def test_json_remediation_record_extension_is_rejected() -> None:
    with pytest.raises(ValueError, match="expected .yaml or .yml"):
        load_record_contents(
            '{"vulnerability_id": "CVE-2025-0001"}',
            Path("remediation-records/legacy.json"),
        )


@pytest.mark.parametrize("duplicate_status", ["affected", "not_affected"])
def test_patch_factory_skips_duplicate_finding_records(
    tmp_path: Path, duplicate_status: str
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    for name, status in (("a", "affected"), ("b", duplicate_status)):
        (record_dir / f"{name}.yaml").write_text(
            yaml.safe_dump(package_record("CVE-2025-0001", status=status)),
            encoding="utf-8",
        )

    assert PatchTaskFactory(config, tmp_path).create_patch_tasks() == []


def test_layer_factory_skips_layer_with_yaml_and_yml_records(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    (record_dir / "demo.yaml").write_text(
        yaml.safe_dump(package_record("CVE-2025-0001", status="affected")),
        encoding="utf-8",
    )
    layer_payload = yaml.safe_dump(
        {
            "layer": "core",
            "current_revision": "old",
            "recommended_revision": "new",
            "rationale": "Provides the fix",
            "side_effects": "None known",
            "affected_vulnerabilities": ["CVE-2025-0001"],
        }
    )
    for suffix in (".yaml", ".yml"):
        (record_dir / f"layer-core{suffix}").write_text(layer_payload, encoding="utf-8")
    patch_tasks = PatchTaskFactory(config, tmp_path).create_patch_tasks()

    assert LayerTaskFactory(config, tmp_path).create_layer_tasks(patch_tasks) == []


def test_patch_factory_skips_same_vulnerability_across_recipes(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    record_dir = tmp_path / "remediation-records"
    record_dir.mkdir()
    for name, recipe in (("a", "demo"), ("b", "other")):
        payload = package_record("CVE-2025-0001", status="affected")
        payload["recipe"] = recipe
        (record_dir / f"{name}.yaml").write_text(
            yaml.safe_dump(payload), encoding="utf-8"
        )

    assert PatchTaskFactory(config, tmp_path).create_patch_tasks() == []
