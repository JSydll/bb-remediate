from pathlib import Path
from threading import Barrier, Lock
from unittest.mock import Mock

import pytest
import yaml

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching import RemediationRecordChange
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


def make_config(tmp_path: Path, *, max_workers: int) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        max_workers=max_workers,
    )


def make_task(recipe: str) -> PackageRemediationTask:
    record = make_record("CVE-2024-1000", None, recipe=recipe)
    return PackageRemediationTask(
        name=recipe,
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
                completed.append(task.name)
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
        name="package-a",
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
        name="package-a",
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


def test_persist_package_records_writes_yaml_in_external_branch_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = make_task("package-a")
    task.records["CVE-2024-2000"] = make_record(
        "CVE-2024-2000",
        "not_affected",
    )

    class Agent:
        def assess(self, _task: PackageRemediationTask) -> bool:
            return True

    engine = AssessmentEngine(Agent(), make_config(tmp_path, max_workers=1))

    paths = engine.persist_package_records(task, workspace)

    assert paths == [
        Path("remediation-records/package-a-CVE-2024-1000.yaml"),
        Path("remediation-records/package-a-CVE-2024-2000.yaml"),
    ]
    assert paths is not None
    records = [
        yaml.safe_load((workspace / path).read_text(encoding="utf-8")) for path in paths
    ]
    assert records[0]["assessment_status"] is None
    assert records[1]["assessment_status"] == "not_affected"
    assert "source_path" not in records[0]
    assert task.records["CVE-2024-1000"].source_path == paths[0]


@pytest.mark.parametrize("absolute_directory", [False, True])
def test_reassessment_updates_existing_record_preserving_other_fields(
    tmp_path: Path, absolute_directory: bool
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = make_task("package-a")
    config = make_config(tmp_path, max_workers=1)
    config.workspace_roots = [workspace]
    if absolute_directory:
        config.remediation_records_dir = workspace / "remediation-records"
    engine = AssessmentEngine(None, config)
    paths = engine.persist_package_records(task, workspace)
    assert paths
    old_path = paths[0]
    new_path = old_path.with_suffix(".yml")
    (workspace / old_path).rename(workspace / new_path)
    payload = yaml.safe_load((workspace / new_path).read_text())
    payload["source_path"] = str(old_path)
    payload["summary"] = "Updated upstream"
    (workspace / new_path).write_text(yaml.safe_dump(payload))
    record = task.records["CVE-2024-1000"]
    record.source_path = new_path
    git = Mock(spec=GitClient)
    git.read_file_at_ref.return_value = (workspace / new_path).read_text()
    changes = (
        RemediationRecordChange(
            new_path,
            task.name,
            task.layer,
            record.vulnerability_id,
            "Updated evidence",
            first_fixed_version="2.0+git${SRCPV}",
        ),
    )

    assert engine.persist_updated_package_records(changes, "base", workspace, git) == [
        new_path
    ]
    updated = yaml.safe_load((workspace / new_path).read_text())
    assert updated["first_fixed_version"] == "2.0+git${SRCPV}"
    assert updated["summary"] == "Updated upstream"
    assert not (workspace / old_path).exists()


@pytest.mark.parametrize(
    "condition", ["missing", "stale", "summary", "mismatched", "symlink"]
)
def test_reassessment_rejects_changed_records(tmp_path: Path, condition: str) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = make_task("package-a")
    engine = AssessmentEngine(None, make_config(tmp_path, max_workers=1))
    paths = engine.persist_package_records(task, workspace)
    assert paths
    path = workspace / paths[0]
    git = Mock(spec=GitClient)
    git.read_file_at_ref.return_value = path.read_text()
    changes = (
        RemediationRecordChange(
            paths[0],
            task.name,
            task.layer,
            "CVE-2024-1000",
            "Updated evidence",
            first_fixed_version="2",
        ),
    )
    if condition == "missing":
        path.unlink()
    elif condition == "symlink":
        other = workspace / "other.yaml"
        path.rename(other)
        path.symlink_to(other)
    else:
        payload = yaml.safe_load(path.read_text())
        field = {
            "stale": "first_fixed_version",
            "summary": "summary",
            "mismatched": "recipe",
        }[condition]
        payload[field] = "other"
        path.write_text(yaml.safe_dump(payload))
    assert (
        engine.persist_updated_package_records(changes, "base", workspace, git) is None
    )


def test_strategy_reassessment_updates_only_approved_record(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = make_task("package-a")
    engine = AssessmentEngine(None, make_config(tmp_path, max_workers=1))
    paths = engine.persist_package_records(task, workspace)
    assert paths
    record = task.records["CVE-2024-1000"]
    old_strategy = record.strategy
    path = workspace / paths[0]
    payload = yaml.safe_load(path.read_text())
    payload["summary"] = "Reviewed separately"
    payload["first_fixed_version"] = "manual-candidate"
    path.write_text(yaml.safe_dump(payload))
    git = Mock(spec=GitClient)
    git.read_file_at_ref.return_value = path.read_text()
    changes = (
        RemediationRecordChange(
            paths[0],
            task.name,
            task.layer,
            record.vulnerability_id,
            f"{old_strategy} failed",
            strategy="custom_patch",
        ),
    )

    assert (
        engine.persist_updated_package_records(changes, "base", workspace, git) == paths
    )
    updated = yaml.safe_load(path.read_text())
    assert updated["strategy"] == "custom_patch"
    assert updated["summary"] == "Reviewed separately"
    assert updated["first_fixed_version"] == "manual-candidate"
    assert old_strategy in updated["recommendation_rationale"]

    assert (
        engine.persist_updated_package_records(changes, "base", workspace, git) is None
    )


def test_persist_layer_record_writes_candidate_revision(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    task = LayerRemediationTask(
        name="meta-product",
        remediation_record=LayerRemediationRecord(
            layer="meta-product",
            current_revision="old",
            recommended_revision="new",
            rationale="Provides fixes",
            side_effects="None known",
            affected_vulnerabilities=["CVE-2024-1000"],
        ),
    )

    class Agent:
        def assess(self, _task: PackageRemediationTask) -> bool:
            return True

    engine = AssessmentEngine(Agent(), make_config(tmp_path, max_workers=1))

    paths = engine.persist_layer_record(task, workspace)

    assert paths == [Path("remediation-records/layer-meta-product.yaml")]
    assert paths is not None
    content = yaml.safe_load((workspace / paths[0]).read_text(encoding="utf-8"))
    assert content["recommended_revision"] == "new"
    assert task.remediation_record is not None
    assert task.remediation_record.source_path == paths[0]
