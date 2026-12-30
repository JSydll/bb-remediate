"""Tests for upstream evidence and package strategy reconciliation."""

from pathlib import Path
from unittest.mock import Mock

from bb_remediate.adapters.upstream.layer_history import (
    FixCandidate,
    FixCandidateConfidence,
    FixCandidateKind,
    LayerHistory,
    LayerImpact,
    TrackedTip,
)
from bb_remediate.assessment.layer_advisor_agent import (
    AdvisorVerdict,
    CandidateAdvice,
    LayerAdvisorAgent,
)
from bb_remediate.assessment.layer_assessor import LayerAssessor
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workspace import Workspace


def _task(
    *,
    strategy: PatcherStrategy = PatcherStrategy.RECIPE_CHERRY_PICK,
) -> tuple[LayerRemediationTask, RemediationRecord]:
    record = RemediationRecord(
        vulnerability_id="CVE-2025-1000",
        recipe="curl",
        layer="meta-example",
        current_version="8.0",
        first_fixed_version="8.1",
        summary="CVE in curl",
        affected_sources=[],
        recommendation_rationale="Initial rationale.",
        threat_model_context="",
        strategy=strategy,
        severity="HIGH",
        assessment_status="affected",
    )
    return (
        LayerRemediationTask(
            name="meta-example",
            package_tasks=[
                PackageRemediationTask(
                    name="curl",
                    layer="meta-example",
                    current_version="8.0",
                    records={record.vulnerability_id: record},
                )
            ],
        ),
        record,
    )


def _history() -> tuple[Mock, TrackedTip]:
    history = Mock(spec=LayerHistory)
    tracked = TrackedTip(
        repository=Mock(),
        branch="scarthgap",
        base="a" * 40,
        tip="b" * 40,
    )
    history.get_tracked_tip.return_value = tracked
    history.get_impact.return_value = LayerImpact(
        commit_count=2,
        changed_paths=(
            Path("recipes/curl/curl_8.1.bb"),
            Path("conf/layer.conf"),
        ),
        deployed_recipe_count=1,
        changed_deployed_recipes=("curl",),
        global_impact_paths=(Path("conf/layer.conf"),),
        compatibility_changes=(),
        impact_rank=10,
    )
    return history, tracked


def test_selects_cherry_pick_and_populates_reviewed_fields(
    tmp_path: Path,
) -> None:
    task, record = _task()
    history, _ = _history()
    candidate = FixCandidate(
        commit="c" * 40,
        target_version="8.1",
        paths=(Path("recipes/curl/curl_8.1.bb"),),
        kind=FixCandidateKind.VERSION_BUMP,
        signals=("message:CVE-2025-1000",),
        confidence=FixCandidateConfidence.HIGH,
    )
    history.find_fix_candidates.return_value = [candidate]
    history.get_recipe_version_at.return_value = "8.1"
    config = PatcherConfig(
        upstream_layers={
            task.name: UpstreamLayerPatcherConfig(
                writable=True,
                upstream_branch="scarthgap",
            )
        }
    )
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})

    assert LayerAssessor(history, config).assess(task, workspace)

    assert record.strategy is PatcherStrategy.RECIPE_CHERRY_PICK
    assert record.cherry_pick_commit == candidate.commit
    assert record.cherry_pick_target_version == "8.1"
    assert record.cherry_pick_paths == ["recipes/curl/curl_8.1.bb"]
    assert "Cherry-pick candidate" in record.recommendation_rationale
    assert task.remediation_record is not None
    assert task.remediation_record.current_revision == "a" * 40
    assert task.remediation_record.recommended_revision == "b" * 40
    assert task.remediation_record.affected_vulnerabilities == ["CVE-2025-1000"]
    assert "Global-impact paths: conf/layer.conf" in (
        task.remediation_record.side_effects
    )


def test_selects_layer_update_when_tip_covers_finding(
    tmp_path: Path,
) -> None:
    task, record = _task(strategy=PatcherStrategy.LAYER_REVISION_UPDATE)
    record.cherry_pick_commit = "old"
    record.cherry_pick_paths = ["old.bb"]
    record.cherry_pick_target_version = "8.0"
    history, _ = _history()
    history.find_fix_candidates.return_value = []
    history.get_recipe_version_at.return_value = "8.2"
    config = PatcherConfig(
        upstream_layers={
            task.name: UpstreamLayerPatcherConfig(
                upstream_branch="scarthgap",
            )
        }
    )

    assert LayerAssessor(history, config).assess(
        task, Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    )

    assert record.strategy is PatcherStrategy.LAYER_REVISION_UPDATE
    assert record.cherry_pick_commit is None
    assert record.cherry_pick_paths is None
    assert record.cherry_pick_target_version is None
    assert "covered=true" in record.recommendation_rationale
    assert task.remediation_record is not None
    assert task.remediation_record.affected_vulnerabilities == ["CVE-2025-1000"]


def test_falls_through_to_package_upgrade_for_patch_only_evidence(
    tmp_path: Path,
) -> None:
    task, record = _task()
    history, _ = _history()
    history.find_fix_candidates.return_value = [
        FixCandidate(
            commit="c" * 40,
            target_version="8.0",
            paths=(Path("recipes/curl/files/CVE-2025-1000.patch"),),
            kind=FixCandidateKind.PATCH_ADDED,
            signals=("patch-name:CVE-2025-1000",),
            confidence=FixCandidateConfidence.HIGH,
        )
    ]
    history.get_recipe_version_at.return_value = "8.0"
    config = PatcherConfig(
        upstream_layers={
            task.name: UpstreamLayerPatcherConfig(
                writable=True,
                upstream_branch="scarthgap",
            )
        }
    )

    assert LayerAssessor(history, config).assess(
        task, Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    )

    assert record.strategy is PatcherStrategy.PACKAGE_UPGRADE
    assert "Patch evidence without a cherry-pickable version bump" in (
        record.recommendation_rationale
    )
    assert task.remediation_record is not None
    assert task.remediation_record.affected_vulnerabilities == []
    assert "full layer revision update is not recommended" in (
        task.remediation_record.rationale
    )


def test_has_no_strategy_when_package_upgrade_is_disabled(
    tmp_path: Path,
) -> None:
    task, record = _task()
    history, _ = _history()
    history.find_fix_candidates.return_value = []
    history.get_recipe_version_at.return_value = "8.0"
    config = PatcherConfig(
        strategies=frozenset(),
    )

    assert LayerAssessor(history, config).assess(
        task, Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    )

    assert record.strategy is None
    assert "Selected strategy: none" in record.recommendation_rationale
    assert task.remediation_record is not None


def test_builds_no_upstream_change_record(tmp_path: Path) -> None:
    task, record = _task()
    history, tracked = _history()
    unchanged = tracked.__class__(
        repository=tracked.repository,
        branch=tracked.branch,
        base=tracked.base,
        tip=tracked.base,
    )
    history.get_tracked_tip.return_value = unchanged
    history.find_fix_candidates.return_value = []
    history.get_recipe_version_at.return_value = record.current_version

    LayerAssessor(history, PatcherConfig()).assess(
        task, Workspace(tmp_path, tmp_path, tmp_path / "state", {})
    )

    assert task.remediation_record is not None
    assert task.remediation_record.affected_vulnerabilities == []
    assert "No upstream change is available" in task.remediation_record.rationale


def test_advisor_can_only_downgrade_or_remove_existing_candidates(
    tmp_path: Path,
) -> None:
    task, record = _task()
    history, tracked = _history()
    candidate = FixCandidate(
        commit="c" * 40,
        target_version="8.1",
        paths=(Path("recipes/curl/curl_8.1.bb"),),
        kind=FixCandidateKind.VERSION_BUMP,
        signals=("version:8.1>=8.1",),
        confidence=FixCandidateConfidence.MEDIUM,
    )
    history.find_fix_candidates.return_value = [candidate]
    history.get_recipe_version_at.return_value = "8.0"
    advisor = Mock(spec=LayerAdvisorAgent)
    advisor.review_candidate.return_value = CandidateAdvice(
        candidate.commit,
        AdvisorVerdict.UNRELATED,
        "Commit only updates unrelated metadata.",
        "",
    )
    advisor.summarize_impact.return_value = "Validate downstream compatibility."
    config = PatcherConfig(
        upstream_layers={
            task.name: UpstreamLayerPatcherConfig(
                writable=True,
                upstream_branch="scarthgap",
            )
        }
    )
    workspace = Workspace(tmp_path, tmp_path, tmp_path / "state", {})

    LayerAssessor(history, config, advisor).assess(task, workspace)

    assert record.strategy is PatcherStrategy.PACKAGE_UPGRADE
    assert record.cherry_pick_commit is None
    advisor.review_candidate.assert_called_once_with(
        workspace, tracked, record, candidate
    )
    assert task.remediation_record is not None
    assert "Advisor impact summary" in task.remediation_record.side_effects
