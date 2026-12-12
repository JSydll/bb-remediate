"""Tests for validating and applying VulnScout assessment reports."""

from pathlib import Path

import pytest

from bb_remediate.adapters.vulnscout.assessment_report import (
    _fixed_version,
    apply_assessment_report,
)
from bb_remediate.adapters.vulnscout.worker import VulnScoutAssessmentResult
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


def make_config(tmp_path: Path) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="product-a",
        product_variant="release-2026-11",
        state_dir=tmp_path / "state",
        patcher_config=PatcherConfig(
            upstream_layers={
                "meta-product": UpstreamLayerPatcherConfig(
                    fork_url="https://example.com/meta-product.git"
                )
            }
        ),
    )


def make_record(vulnerability_id: str) -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id=vulnerability_id,
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        first_fixed_version="",
        summary=f"Summary for {vulnerability_id}",
        affected_sources=[],
        recommendation_rationale="Initial rationale",
        threat_model_context="Initial threat context",
        strategy="unspecified",
        severity="HIGH",
    )


def test_osv_uses_lowest_fixed_version_for_exact_target_before_nvd() -> None:
    def target(
        package: str, events: list[dict[str, str]], kind: str = "ECOSYSTEM"
    ) -> dict:
        return {
            "package": package,
            "version_evidence": {
                "osv": {
                    "state": "available",
                    "advisories": [
                        {
                            "affected": [
                                {
                                    "package": {"ecosystem": "PyPI", "name": "example"},
                                    "ranges": [{"type": kind, "events": events}],
                                }
                            ]
                        }
                    ],
                }
            },
        }

    assessment = {
        "version_evidence": {
            "nvd": {
                "state": "available",
                "constraints_by_product": {"example": {"fix": [">=? 5.0"]}},
            }
        },
        "targets": [
            target("package-a@0.9", [{"fixed": "0.1"}]),
            target(
                "package-a@1.0",
                [{"introduced": "0"}, {"fixed": "1.10"}, {"fixed": "1.2"}],
            ),
        ],
    }

    version, rationale = _fixed_version(assessment, "package-a", "1.0")
    assert version == "1.2"
    assert "OSV" in rationale


def test_ambiguous_targets_fall_back_to_nvd() -> None:
    target = {
        "package": "package-a@1.0",
        "version_evidence": {
            "osv": {
                "state": "available",
                "advisories": [
                    {
                        "affected": [
                            {
                                "package": {"ecosystem": "PyPI"},
                                "ranges": [
                                    {"type": "ECOSYSTEM", "events": [{"fixed": "1.2"}]}
                                ],
                            }
                        ]
                    }
                ],
            }
        },
    }
    assessment = {
        "targets": [dict(target, variant_id="one"), dict(target, variant_id="two")],
        "version_evidence": {
            "nvd": {
                "state": "available",
                "constraints_by_product": {"example": {"fix": [">=? 2.0"]}},
            }
        },
    }
    assert _fixed_version(assessment, "package-a", "1.0")[0] == "2.0"


def test_assessment_applies_osv_candidate_and_revision_strategy(tmp_path: Path) -> None:
    record = make_record("CVE-2024-1000")
    task = PackageRemediationTask(
        "package-a",
        "meta-product",
        "1.0",
        {record.vulnerability_id: record},
    )
    result = VulnScoutAssessmentResult(
        report={
            "results": [
                {
                    "id": record.vulnerability_id,
                    "targets": [{"assessment_ids": ["assessment-1"]}],
                }
            ]
        },
        assessments={
            "assessment-1": {
                "vuln_id": record.vulnerability_id,
                "status": "affected",
                "targets": [
                    {
                        "variant_id": "variant-uuid",
                        "package": "package-a@1.0",
                        "version_evidence": {
                            "osv": {
                                "state": "available",
                                "advisories": [
                                    {
                                        "affected": [
                                            {
                                                "package": {"ecosystem": "PyPI"},
                                                "ranges": [
                                                    {
                                                        "type": "ECOSYSTEM",
                                                        "events": [
                                                            {"introduced": "0"},
                                                            {"fixed": "1.2.3"},
                                                        ],
                                                    }
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        },
                    }
                ],
            }
        },
        result_file=tmp_path / "result.json",
    )

    apply_assessment_report(task, result, make_config(tmp_path))

    assert record.first_fixed_version == "1.2.3"
    assert record.strategy == "recipe_version_update_cherrypick"
    assert "OSV fixed-version candidate: 1.2.3" in record.recommendation_rationale


def test_git_fixed_events_are_not_versions() -> None:
    assessment = {
        "targets": [
            {
                "package": "package-a@1.0",
                "version_evidence": {
                    "osv": {
                        "state": "available",
                        "advisories": [
                            {
                                "affected": [
                                    {
                                        "ranges": [
                                            {
                                                "type": "GIT",
                                                "events": [
                                                    {
                                                        "fixed": "0123456789abcdef0123456789abcdef01234567"
                                                    }
                                                ],
                                            }
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                },
            }
        ]
    }
    assert _fixed_version(assessment, "package-a", "1.0") == ("", "")


@pytest.mark.parametrize(
    ("osv_events", "nvd_fix", "expected"),
    [
        ([{"fixed": "commit-hash"}], [">=? 1.2.3"], "1.2.3"),
        ([{"fixed": "1.2"}, {"fixed": "not-a-version"}], [">= 2.0"], "2.0"),
        ([], [">=? 1.2", ">=? 2.0"], ""),
        ([], ["> 1.2"], ""),
        ([], [], ""),
    ],
)
def test_invalid_or_ambiguous_evidence_is_not_assumed(
    osv_events: list[dict[str, str]], nvd_fix: list[str], expected: str
) -> None:
    assessment = {
        "version_evidence": {
            "nvd": {
                "state": "available",
                "constraints_by_product": {"example": {"fix": nvd_fix}},
            }
        },
        "targets": [
            {
                "package": "package-a@1.0",
                "version_evidence": {
                    "osv": {
                        "state": "available",
                        "advisories": [
                            {
                                "affected": [
                                    {
                                        "package": {"ecosystem": "PyPI"},
                                        "ranges": [
                                            {"type": "ECOSYSTEM", "events": osv_events}
                                        ],
                                    }
                                ]
                            }
                        ],
                    }
                },
            }
        ],
    }
    assert _fixed_version(assessment, "package-a", "1.0")[0] == expected


def test_incomplete_report_does_not_mutate_records(tmp_path: Path) -> None:
    record = make_record("CVE-2024-1000")
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={record.vulnerability_id: record},
    )
    result = VulnScoutAssessmentResult(
        report={"results": []},
        assessments={},
        result_file=tmp_path / "package-a.json",
    )

    with pytest.raises(ValueError, match="no assessment"):
        apply_assessment_report(task, result, make_config(tmp_path))

    assert task.records[record.vulnerability_id] is record
    assert record.strategy == "unspecified"
