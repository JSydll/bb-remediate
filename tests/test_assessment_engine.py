from pathlib import Path
from threading import Barrier, Lock

import pytest

from bb_remediate import PackageRemediationTask, RemediationRecord
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.workflow_config import WorkflowConfig


def make_config(tmp_path: Path, *, max_workers: int) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        max_workers=max_workers,
    )


def make_task(recipe: str) -> PackageRemediationTask:
    record = make_record("CVE-2024-1000", None, recipe=recipe)
    return PackageRemediationTask(
        recipe=recipe,
        layer="meta-product",
        current_version="1.0",
        records={record.vulnerability_id: record},
    )


def make_record(
    vulnerability_id: str,
    assessment_status: str | None,
    *,
    recipe: str = "package-a",
) -> RemediationRecord:
    return RemediationRecord(
        vulnerability_id=vulnerability_id,
        recipe=recipe,
        layer="meta-product",
        current_version="1.0",
        first_fixed_version="",
        summary="Finding summary",
        affected_sources=[],
        recommendation_rationale="Assessment rationale",
        threat_model_context="Threat context",
        strategy="unspecified",
        severity="HIGH",
        assessment_status=assessment_status,
    )


def test_assess_packages_runs_separate_tasks_concurrently(tmp_path: Path) -> None:
    barrier = Barrier(2)
    completed: list[str] = []
    lock = Lock()

    class ConcurrentAgent:
        def assess(self, task: PackageRemediationTask) -> bool:
            barrier.wait(timeout=2)
            with lock:
                completed.append(task.recipe)
            return True

    engine = AssessmentEngine(ConcurrentAgent(), make_config(tmp_path, max_workers=2))

    assert engine.assess_packages([make_task("package-a"), make_task("package-b")])
    assert set(completed) == {"package-a", "package-b"}


def test_assess_packages_returns_true_for_no_tasks(tmp_path: Path) -> None:
    class Agent:
        def assess(self, _task: PackageRemediationTask) -> bool:
            pytest.fail("agent should not be called for an empty task list")

    engine = AssessmentEngine(Agent(), make_config(tmp_path, max_workers=1))

    assert engine.assess_packages([])


def test_assess_packages_skips_fully_assessed_recreated_task(
    tmp_path: Path,
) -> None:
    class Agent:
        def assess(self, _task: PackageRemediationTask) -> bool:
            pytest.fail("an assessed task must not be submitted again")

    record = make_record("CVE-2024-1000", "not_affected")
    task = PackageRemediationTask(
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        records={record.vulnerability_id: record},
    )
    engine = AssessmentEngine(Agent(), make_config(tmp_path, max_workers=1))

    assert engine.assess_packages([task])
    assert task.records["CVE-2024-1000"] is record


def test_assess_packages_only_submits_unassessed_findings(
    tmp_path: Path,
) -> None:
    assessed = make_record("CVE-2024-1000", "under_investigation")
    pending = make_record("CVE-2024-2000", None)
    task = PackageRemediationTask(
        recipe="package-a",
        layer="meta-product",
        current_version="1.0",
        records={
            assessed.vulnerability_id: assessed,
            pending.vulnerability_id: pending,
        },
    )

    class Agent:
        def assess(self, pending_task: PackageRemediationTask) -> bool:
            assert list(pending_task.records) == ["CVE-2024-2000"]
            pending_task.records["CVE-2024-2000"].assessment_status = "affected"
            return True

    engine = AssessmentEngine(Agent(), make_config(tmp_path, max_workers=1))

    assert engine.assess_packages([task])
    assert task.records["CVE-2024-1000"] is assessed
    assert assessed.assessment_status == "under_investigation"
    assert task.records["CVE-2024-2000"] is pending
    assert pending.assessment_status == "affected"


def test_assessment_engine_requires_positive_worker_limit(
    tmp_path: Path,
) -> None:
    class Agent:
        def assess(self, _task: PackageRemediationTask) -> bool:
            return True

    with pytest.raises(ValueError, match="positive integer"):
        AssessmentEngine(Agent(), make_config(tmp_path, max_workers=0))
