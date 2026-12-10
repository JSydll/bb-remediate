import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from bb_remediate.assessment.remediation_records import (
    load_record_contents,
    package_record_from_payload,
)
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
    manager.git.list_remote_branches.return_value = []
    manager.git.fetch_branch.return_value = True
    manager.git.list_files_at_ref.side_effect = lambda _workspace, reference, _directory: (
        [Path("remediation-records/open.yml")]
        if reference == "origin/bb-remediate/assessment/open"
        else []
    )
    manager.git.read_file_at_ref.return_value = yaml.safe_dump(
        package_record("CVE-2025-0002")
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
    assert list(tasks[0].records) == ["CVE-2025-0001", "CVE-2025-0003"]
    manager.git.list_remote_branches.assert_called_once_with(
        tmp_path,
        "bb-remediate/assessment/",
    )
    manager.git.fetch_branch.assert_called_once_with(
        tmp_path,
        "bb-remediate/assessment/open",
    )


def test_assessment_tasks_exclude_records_on_authoritative_main(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    write_sbom(config.sbom_path)
    manager = Mock()
    manager.integration_workspace = tmp_path
    manager.git.list_remote_branches.return_value = []
    approved_path = Path("remediation-records/approved.yaml")
    manager.git.list_files_at_ref.return_value = [approved_path]
    manager.git.read_file_at_ref.return_value = yaml.safe_dump(
        package_record("CVE-2025-0001")
    )
    pull_requests = Mock()
    pull_requests.list_open.return_value = {}

    tasks = AssessmentTaskFactory(
        config, manager, pull_requests
    ).create_assessment_tasks()

    assert [vulnerability for task in tasks for vulnerability in task.records] == [
        "CVE-2025-0002",
        "CVE-2025-0003",
    ]
    manager.git.list_files_at_ref.assert_called_once_with(
        tmp_path,
        "main",
        Path("remediation-records"),
    )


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
    assert layer_tasks[0].packages[0].first_fixed_versions == {"CVE-2025-0001": "1.3"}
    assert layer_tasks[0].remediation_record is not None
    assert layer_tasks[0].remediation_record.recommended_revision == "new"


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
