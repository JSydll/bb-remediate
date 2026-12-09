from collections.abc import Sequence
from pathlib import Path

import pytest

from bb_remediate.adapters.vulnscout import worker_pool as worker_pool_module
from bb_remediate.adapters.vulnscout.agent import VulnScoutAgent
from bb_remediate.adapters.vulnscout.worker import VulnScoutAssessmentResult
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


def make_config(tmp_path: Path, *, max_workers: int = 1) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="product-a",
        product_variant="release-2026-11",
        state_dir=tmp_path / "state",
        max_workers=max_workers,
        patcher_config=PatcherConfig(
            upstream_layers={
                "meta-product": UpstreamLayerPatcherConfig(
                    fork_url="https://example.com/meta-product.git"
                )
            }
        ),
    )


def make_record(vulnerability_id: str, *, fixed_version: str = "") -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id=vulnerability_id,
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        first_fixed_version=fixed_version,
        summary=f"Summary for {vulnerability_id}",
        affected_sources=[],
        recommendation_rationale="Initial rationale",
        threat_model_context="Initial threat context",
        strategy="unspecified",
        severity="HIGH",
    )


class FakeWorker:
    def __init__(self, result: VulnScoutAssessmentResult) -> None:
        self.result = result
        self.arguments: list[str] | None = None
        self.result_name: str | None = None

    def run_assessment(
        self,
        arguments: Sequence[str],
        *,
        result_name: str | None = None,
    ) -> VulnScoutAssessmentResult:
        self.arguments = list(arguments)
        self.result_name = result_name
        return self.result


def test_assess_records_status_and_enriches_each_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={
            "CVE-2024-1000": make_record("CVE-2024-1000"),
            "CVE-2024-2000": make_record("CVE-2024-2000"),
        },
    )
    result = VulnScoutAssessmentResult(
        report={
            "results": [
                {
                    "id": "CVE-2024-1000",
                    "targets": [{"assessment_ids": ["assessment-1"]}],
                    "fix": {"versions_fixing": ["1.2"]},
                },
                {
                    "id": "CVE-2024-2000",
                    "targets": [{"assessment_ids": ["assessment-2"]}],
                },
            ]
        },
        assessments={
            "assessment-1": {
                "status": "affected",
                "justification": "The package is used in a reachable component.",
                "impact_statement": "A remote actor could exploit this path.",
                "workaround": "Disable the exposed service.",
            },
            "assessment-2": {"status": "not_affected"},
        },
        result_file=tmp_path / "package-a.json",
    )
    worker = FakeWorker(result)
    worker_ids: list[str] = []

    def create_worker(config: WorkflowConfig, *, worker_id: str) -> FakeWorker:
        assert config.product_name == "product-a"
        worker_ids.append(worker_id)
        return worker

    monkeypatch.setattr(worker_pool_module, "VulnScoutWorker", create_worker)
    agent = VulnScoutAgent(make_config(tmp_path))

    assert agent.assess(task) is True
    assert list(task.records) == ["CVE-2024-1000", "CVE-2024-2000"]
    record = task.records["CVE-2024-1000"]
    assert record.recommendation_rationale == (
        "Justification: The package is used in a reachable component.\n"
        "Workaround: Disable the exposed service.\n"
        "Default strategy selected by priority: recipe_version_update_cherrypick."
    )
    assert record.threat_model_context == "A remote actor could exploit this path."
    assert record.strategy == "recipe_version_update_cherrypick"
    assert record.first_fixed_version == "1.2"
    assert record.assessment_status == "affected"
    assert record.summary == "Summary for CVE-2024-1000"
    not_affected = task.records["CVE-2024-2000"]
    assert not_affected.assessment_status == "not_affected"
    assert not_affected.first_fixed_version == ""
    assert not_affected.strategy == "unspecified"
    assert worker.arguments == [
        "--ai-assess",
        "--cve",
        "CVE-2024-1000",
        "--cve",
        "CVE-2024-2000",
        "--json",
    ]
    assert worker.result_name is None
    assert worker_ids == ["worker-0"]


def test_assess_selects_upstream_backport_without_a_known_fixed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={"CVE-2024-1000": make_record("CVE-2024-1000")},
    )
    worker = FakeWorker(
        VulnScoutAssessmentResult(
            report={
                "results": [
                    {
                        "id": "CVE-2024-1000",
                        "targets": [
                            {
                                "package": "package-a",
                                "assessment_ids": ["assessment-1"],
                            },
                            {
                                "package": "package-b",
                                "assessment_ids": ["assessment-other-package"],
                            },
                        ],
                    }
                ]
            },
            assessments={
                "assessment-1": {"status": "affected"},
                "assessment-other-package": {"status": "not_affected"},
            },
            result_file=tmp_path / "package-a.json",
        )
    )
    monkeypatch.setattr(
        worker_pool_module,
        "VulnScoutWorker",
        lambda _config, *, worker_id: worker,
    )
    agent = VulnScoutAgent(make_config(tmp_path))

    assert agent.assess(task) is True
    assert task.records["CVE-2024-1000"].strategy == "upstream_patch_backport"
    assert task.records["CVE-2024-1000"].assessment_status == "affected"
    assert "Default strategy selected by priority: upstream_patch_backport." in (
        task.records["CVE-2024-1000"].recommendation_rationale
    )


@pytest.mark.parametrize(
    "fix",
    [
        None,
        {"versions_fixing": []},
        {"versions_fixing": ["1.2", "2.0"]},
        {"versions_fixing": [None]},
        {"versions_fixing": [""]},
    ],
)
def test_invalid_fixed_version_evidence_means_no_known_fix(fix: object) -> None:
    report = {
        "results": [
            {
                "id": "CVE-2024-1000",
                "fix": fix,
            }
        ]
    }

    assert VulnScoutAgent._fixed_versions_by_vulnerability(report) == {}


def test_assess_retains_under_investigation_status_and_rationale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = make_record("CVE-2024-1000")
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={"CVE-2024-1000": record},
    )
    worker = FakeWorker(
        VulnScoutAssessmentResult(
            report={
                "results": [
                    {
                        "id": "CVE-2024-1000",
                        "targets": [{"assessment_ids": ["assessment-1"]}],
                    }
                ]
            },
            assessments={
                "assessment-1": {
                    "status": "under_investigation",
                    "status_notes": "More product context is required.",
                }
            },
            result_file=tmp_path / "package-a.json",
        )
    )
    monkeypatch.setattr(
        worker_pool_module,
        "VulnScoutWorker",
        lambda _config, *, worker_id: worker,
    )
    agent = VulnScoutAgent(make_config(tmp_path))

    assert agent.assess(task) is True
    assert task.records["CVE-2024-1000"] is record
    assert record.assessment_status == "under_investigation"
    assert record.recommendation_rationale == (
        "Status notes: More product context is required."
    )
    assert record.strategy == "unspecified"


def test_assess_does_not_mutate_task_when_report_is_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = make_record("CVE-2024-1000")
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={"CVE-2024-1000": original},
    )
    worker = FakeWorker(
        VulnScoutAssessmentResult(
            report={"results": []},
            assessments={},
            result_file=tmp_path / "package-a.json",
        )
    )
    monkeypatch.setattr(
        worker_pool_module,
        "VulnScoutWorker",
        lambda _config, *, worker_id: worker,
    )
    agent = VulnScoutAgent(make_config(tmp_path))

    with pytest.raises(ValueError, match="no assessment"):
        agent.assess(task)

    assert task.records["CVE-2024-1000"] is original
    assert original.strategy == "unspecified"


def test_assess_empty_task_does_not_run_a_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    task = PackageRemediationTask(
        name="package-a",
        layer="meta-product",
        current_version="1.0",
        records={},
    )
    monkeypatch.setattr(
        worker_pool_module,
        "VulnScoutWorker",
        lambda _config, *, worker_id: object(),
    )
    agent = VulnScoutAgent(make_config(tmp_path))

    assert agent.assess(task) is True
