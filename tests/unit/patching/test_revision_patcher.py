"""Tests for planning and executing revision remediation."""

import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from threading import Barrier, Event

import pytest

from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching import RemediationRecordChange
from bb_remediate.patching.layer_revision_update_strategy import (
    LayerRevisionUpdateAction,
)
from bb_remediate.patching.package_upgrade_strategy import PackageUpgradeAction
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    PatcherStrategy,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickAction
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workspace import Workspace


class FakeStrategy:
    def __init__(
        self,
        name: str,
        candidates: tuple[RevisionCandidate, ...],
        *,
        result: bool = True,
    ) -> None:
        self.name = PatcherStrategy(name)
        self.candidates = candidates
        self.result = result
        self.executed: list[RevisionCandidate] = []
        self.evaluated = 0

    def evaluate(
        self,
        _task: LayerRemediationTask,
        _workspace: Workspace,
    ) -> tuple[RevisionCandidate, ...]:
        self.evaluated += 1
        return self.candidates

    def execute(
        self,
        candidate: RevisionCandidate,
        _task: LayerRemediationTask,
        _workspace: Workspace,
    ) -> bool:
        self.executed.append(candidate)
        return self.result


def _task(
    strategy: str = "recipe_version_update_cherrypick",
) -> LayerRemediationTask:
    return LayerRemediationTask(
        name="meta-networking",
        package_tasks=[
            _package("curl", "8.0", {"CVE-2025-0001": ("8.1", strategy)}),
            _package("libssh", "0.9", {"CVE-2025-0002": ("1.0", strategy)}),
        ],
        remediation_record=LayerRemediationRecord(
            layer="meta-networking",
            current_revision="base",
            recommended_revision="fixed",
            rationale="Reviewed",
            side_effects="None",
            affected_vulnerabilities=["CVE-2025-0001", "CVE-2025-0002"],
        ),
    )


def _package(
    recipe: str, current_version: str, requirements: dict[str, tuple[str, str]]
) -> PackageRemediationTask:
    records = {
        finding: RemediationRecord(
            vulnerability_id=finding,
            recipe=recipe,
            layer="meta-networking",
            current_version=current_version,
            first_fixed_version=version,
            summary="summary",
            affected_sources=[],
            recommendation_rationale="reason",
            threat_model_context="context",
            strategy=strategy,
            severity="HIGH",
        )
        for finding, (version, strategy) in requirements.items()
    }
    return PackageRemediationTask(recipe, "meta-networking", current_version, records)


def _change(recipe: str, finding: str, version: str) -> RemediationRecordChange:
    return RemediationRecordChange(
        None,
        recipe,
        "meta-networking",
        finding,
        "First fixed version changed; reassessment is required.",
        first_fixed_version=version,
    )


def _cherry_pick(
    recipe: str,
    vulnerability_id: str,
    *,
    impact_rank: int = 1,
) -> RevisionCandidate:
    return RevisionCandidate(
        strategy=PatcherStrategy.RECIPE_CHERRY_PICK,
        action=RecipeCherryPickAction(
            recipe=recipe,
            upstream_commit=f"commit-{recipe}",
            target_version="1.0",
        ),
        covered_requirements=frozenset({(recipe, vulnerability_id)}),
        impact_rank=impact_rank,
        evidence=("upstream version bump",),
    )


def _layer_update(impact_rank: int = 5) -> RevisionCandidate:
    return RevisionCandidate(
        strategy=PatcherStrategy.LAYER_REVISION_UPDATE,
        action=LayerRevisionUpdateAction(
            base_revision="base",
            target_revision="fixed",
            impact_assessment="Two required recipes are fixed.",
        ),
        covered_requirements=frozenset(
            {
                ("curl", "CVE-2025-0001"),
                ("libssh", "CVE-2025-0002"),
            }
        ),
        impact_rank=impact_rank,
        evidence=("reviewed stable revision",),
    )


def _upgrade(recipe: str, vulnerability_id: str) -> RevisionCandidate:
    return RevisionCandidate(
        strategy=PatcherStrategy.PACKAGE_UPGRADE,
        action=PackageUpgradeAction(recipe=recipe, target_version="1.0"),
        covered_requirements=frozenset({(recipe, vulnerability_id)}),
        impact_rank=10,
        evidence=("no suitable upstream revision",),
    )


def _workspace(tmp_path: Path) -> Workspace:
    return Workspace(
        root=tmp_path,
        build_dir=tmp_path,
        state_dir=tmp_path / "state",
        env={},
    )


def _patcher(*strategies: FakeStrategy) -> RevisionPatcher:
    return RevisionPatcher(
        strategies,
        PatcherConfig(
            upstream_layers={
                "meta-networking": UpstreamLayerPatcherConfig(writable=True)
            }
        ),
    )


class ReportingStrategy(FakeStrategy):
    def __init__(self, candidates, revisions=(), outcomes=()):
        super().__init__("recipe_version_update_cherrypick", candidates)
        self.revisions = revisions
        self.outcomes = iter(outcomes)

    def evaluate(self, task, workspace):
        self.evaluated += 1
        return StrategyEvaluation(self.candidates, record_changes=self.revisions)

    def execute(self, candidate, task, workspace):
        self.executed.append(candidate)
        return next(self.outcomes, StrategyOutcome(True))


@pytest.mark.parametrize("version", ["8.2+git${SRCPV}", "", "8.0", "1:2.0+gitAUTOINC"])
def test_changed_fixed_version_requires_review(tmp_path: Path, version: str) -> None:
    task = _task()
    report = _change("curl", "CVE-2025-0001", version)
    strategy = ReportingStrategy((_cherry_pick("curl", "CVE-2025-0001"),), (report,))

    result = _patcher(strategy).patch(task, _workspace(tmp_path))
    assert not result
    assert result.changes[0].first_fixed_version == version
    package = task.package_tasks[0]
    assert package.records["CVE-2025-0001"].first_fixed_version == "8.1"
    assert not strategy.executed


def test_unchanged_fixed_version_proceeds(tmp_path: Path) -> None:
    task = _task()
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = ReportingStrategy(candidates, (_change("curl", "CVE-2025-0001", "8.1"),))
    result = _patcher(strategy).patch(task, _workspace(tmp_path))
    assert result
    assert len(strategy.executed) == 2
    assert not result.changes


def test_planning_uses_only_applicable_fixed_version_records(tmp_path: Path) -> None:
    task = _task()
    extra = _package(
        "curl",
        "8.0",
        {
            "CVE-empty": ("", "package_upgrade"),
            "CVE-unaffected": ("9", "package_upgrade"),
            "CVE-patch": ("9", "custom_patch"),
        },
    )
    extra.records["CVE-unaffected"].assessment_status = "not_affected"
    task.package_tasks[0].records.update(extra.records)
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = ReportingStrategy(candidates)

    result = _patcher(strategy).patch(task, _workspace(tmp_path))

    assert result
    assert strategy.executed == list(candidates)


@pytest.mark.parametrize(
    "reports,missing",
    [
        ((_change("unknown", "CVE-2025-0001", "9"),), False),
        ((_change("curl", "CVE-2025-0001", "  "),), False),
        ((_change("curl", "CVE-2025-0001", "9\n"),), False),
        (
            (replace(_change("curl", "CVE-2025-0001", "9"), path=Path("other.yaml")),),
            False,
        ),
        ((replace(_change("curl", "CVE-2025-0001", "9"), layer="other"),), False),
        (("invalid",), False),
        (
            (
                _change("curl", "CVE-2025-0001", "9"),
                _change("curl", "CVE-2025-0001", "10"),
            ),
            False,
        ),
        (
            (
                _change("curl", "CVE-2025-0001", "9"),
                _change("curl", "CVE-2025-0001", "8.1"),
            ),
            False,
        ),
        (
            (
                _change("curl", "CVE-2025-0001", "9"),
                replace(
                    _change("libssh", "CVE-2025-0002", "2"), path=Path("wrong.yaml")
                ),
            ),
            False,
        ),
        ((_change("curl", "CVE-2025-0001", "9"),), True),
    ],
)
def test_invalid_reports_fail_without_partial_update(
    tmp_path: Path, reports, missing: bool
) -> None:
    task = _task()
    if missing:
        task.package_tasks[0].records.clear()
    strategy = ReportingStrategy((_cherry_pick("curl", "CVE-2025-0001"),), reports)
    result = _patcher(strategy).patch(task, _workspace(tmp_path))
    assert not result
    if not missing:
        assert (
            task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version == "8.1"
        )
    assert not result.changes
    assert not strategy.executed


def test_invalid_duplicate_record_identity_fails_closed(tmp_path: Path) -> None:
    task = _task()
    task.package_tasks.append(
        _package(
            "curl",
            "8.0",
            {"CVE-2025-0001": ("8.1", "recipe_version_update_cherrypick")},
        )
    )
    strategy = ReportingStrategy((), (_change("curl", "CVE-2025-0001", "9"),))

    result = _patcher(strategy).patch(task, _workspace(tmp_path))

    assert not result
    assert not result.changes
    assert strategy.evaluated == 0


def test_record_change_proposals_merge_and_require_review(tmp_path: Path) -> None:
    task = _task()
    strategy_change = replace(
        _change("curl", "CVE-2025-0001", "8.1"),
        first_fixed_version=None,
        strategy=PatcherStrategy.PACKAGE_UPGRADE,
    )
    strategy = ReportingStrategy(
        (), (_change("curl", "CVE-2025-0001", "9"), strategy_change)
    )

    result = _patcher(strategy).patch(task, _workspace(tmp_path))

    assert not result
    assert len(result.changes) == 1
    assert result.changes[0].first_fixed_version == "9"
    assert result.changes[0].strategy == "package_upgrade"
    assert task.package_tasks[0].records["CVE-2025-0001"].strategy == (
        "recipe_version_update_cherrypick"
    )


def test_execution_revision_stops_remaining_actions(tmp_path: Path) -> None:
    task = _task()
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    outcome = StrategyOutcome(
        True,
        record_changes=(_change("curl", "CVE-2025-0001", "9"),),
    )
    strategy = ReportingStrategy(candidates, outcomes=(outcome,))
    patcher = _patcher(strategy)
    result = patcher.patch(task, _workspace(tmp_path))
    assert not result
    assert len(strategy.executed) == 1
    assert result.changes[0].first_fixed_version == "9"
    assert not result.outcomes[0]["success"]


def test_new_fixed_version_requires_review(tmp_path: Path) -> None:
    task = _task()
    task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version = ""
    strategy = ReportingStrategy((), (_change("curl", "CVE-2025-0001", "8.1"),))
    result = _patcher(strategy).patch(task, _workspace(tmp_path))
    assert not result
    assert result.changes[0].first_fixed_version == "8.1"
    assert task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version == ""


def test_fallback_is_not_evaluated_before_review(
    tmp_path: Path,
) -> None:
    task = _task()
    approved = FakeStrategy("recipe_version_update_cherrypick", ())
    fallback = ReportingStrategy((), (_change("curl", "CVE-2025-0001", "9"),))
    fallback.name = PatcherStrategy.PACKAGE_UPGRADE
    result = _patcher(approved, fallback).patch(task, _workspace(tmp_path))
    assert not result
    assert fallback.evaluated == 0
    assert task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version == "8.1"
    assert (
        task.package_tasks[0].records["CVE-2025-0001"].strategy
        == "recipe_version_update_cherrypick"
    )
    assert result.changes[0].strategy == "layer_revision_update"


def test_conflicting_strategies_do_not_apply_partial_revisions(tmp_path: Path) -> None:
    task = _task()
    task.package_tasks[1].records["CVE-2025-0002"].strategy = "package_upgrade"
    first = ReportingStrategy((), (_change("curl", "CVE-2025-0001", "9"),))
    second = ReportingStrategy((), (_change("curl", "CVE-2025-0001", "10"),))
    second.name = PatcherStrategy.PACKAGE_UPGRADE
    result = _patcher(first, second).patch(task, _workspace(tmp_path))
    assert not result
    assert task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version == "8.1"
    assert not result.changes


@pytest.mark.parametrize("record_exists,revision", [(False, "fixed"), (True, "other")])
def test_layer_revision_must_match_approved_record(
    tmp_path: Path, record_exists: bool, revision: str
) -> None:
    task = _task("layer_revision_update")
    if record_exists:
        assert task.remediation_record is not None
        task.remediation_record.recommended_revision = revision
    else:
        task.remediation_record = None
    strategy = FakeStrategy("layer_revision_update", (_layer_update(),))
    assert not _patcher(strategy).patch(task, _workspace(tmp_path))
    assert not strategy.executed


def test_concurrent_workspaces_keep_patch_results_separate(tmp_path: Path) -> None:
    barrier = Barrier(2, timeout=5)
    review_finished = Event()
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )

    class ConcurrentStrategy(FakeStrategy):
        def evaluate(self, task, workspace):
            barrier.wait()
            if workspace.root.name == "review":
                return StrategyEvaluation(
                    (), record_changes=(_change("curl", "CVE-2025-0001", "9"),)
                )
            assert review_finished.wait(timeout=5)
            return StrategyEvaluation(candidates)

    strategy = ConcurrentStrategy("recipe_version_update_cherrypick", candidates)
    patcher = _patcher(strategy)

    def run_review():
        try:
            return patcher.patch(_task(), _workspace(tmp_path / "review"))
        finally:
            review_finished.set()

    with ThreadPoolExecutor(max_workers=2) as executor:
        review_future = executor.submit(run_review)
        patch_future = executor.submit(
            patcher.patch, _task(), _workspace(tmp_path / "patch")
        )
        review = review_future.result()
        patched = patch_future.result()

    assert not review and review.changes[0].first_fixed_version == "9"
    assert review.plan is None and not review.outcomes
    assert patched and not patched.changes
    assert patched.plan is not None and patched.plan.actions == candidates
    assert len(patched.outcomes) == 2
    for name, result in (("review", review), ("patch", patched)):
        saved = json.loads(
            (tmp_path / name / "state" / "revision-plan.json").read_text(
                encoding="utf-8"
            )
        )
        assert saved["succeeded"] == result.succeeded
        assert len(saved["outcomes"]) == len(result.outcomes)


def test_plan_selects_complete_least_impact_actions_before_execution(
    tmp_path: Path,
) -> None:
    cherry_picks = (
        _cherry_pick("curl", "CVE-2025-0001", impact_rank=3),
        _cherry_pick("libssh", "CVE-2025-0002", impact_rank=3),
    )
    cherry_strategy = FakeStrategy("recipe_version_update_cherrypick", cherry_picks)
    layer_candidate = _layer_update(impact_rank=3)
    layer_strategy = FakeStrategy("layer_revision_update", (layer_candidate,))
    patcher = _patcher(cherry_strategy, layer_strategy)

    result = patcher.patch(_task("layer_revision_update"), _workspace(tmp_path))

    assert result
    assert result.plan is not None
    assert result.plan.actions == (layer_candidate,)
    assert cherry_strategy.evaluated == 0
    assert cherry_strategy.executed == []
    assert layer_strategy.evaluated == 1
    assert layer_strategy.executed == [layer_candidate]


def test_plan_prefers_targeted_actions_when_their_combined_impact_is_lower(
    tmp_path: Path,
) -> None:
    cherry_picks = (
        _cherry_pick("curl", "CVE-2025-0001", impact_rank=1),
        _cherry_pick("libssh", "CVE-2025-0002", impact_rank=1),
    )
    cherry_strategy = FakeStrategy("recipe_version_update_cherrypick", cherry_picks)
    layer_candidate = _layer_update(impact_rank=3)
    layer_strategy = FakeStrategy("layer_revision_update", (layer_candidate,))
    patcher = _patcher(cherry_strategy, layer_strategy)

    result = patcher.patch(_task(), _workspace(tmp_path))

    assert result
    assert result.plan is not None
    assert result.plan.actions == cherry_picks
    assert cherry_strategy.evaluated == 1
    assert cherry_strategy.executed == list(cherry_picks)
    assert layer_strategy.evaluated == 0
    assert layer_strategy.executed == []


def test_plan_does_not_select_overlapping_candidate_coverage(tmp_path: Path) -> None:
    task = LayerRemediationTask(
        name="meta-networking",
        package_tasks=[
            _package(
                "curl", "8.0", {"CVE-2025-0001": ("8.1", "layer_revision_update")}
            ),
            _package(
                "libssh",
                "0.9",
                {
                    "CVE-2025-0002": ("1.0", "recipe_version_update_cherrypick"),
                    "CVE-2025-0003": ("1.1", "package_upgrade"),
                },
            ),
        ],
        remediation_record=LayerRemediationRecord(
            "meta-networking", "base", "fixed", "Reviewed", "None", ["CVE-2025-0001"]
        ),
    )
    layer_candidate = RevisionCandidate(
        strategy=PatcherStrategy.LAYER_REVISION_UPDATE,
        action=LayerRevisionUpdateAction(
            base_revision="base",
            target_revision="fixed",
            impact_assessment="Fixes curl and the first libssh finding.",
        ),
        covered_requirements=frozenset({("curl", "CVE-2025-0001")}),
        impact_rank=1,
        evidence=("Layer assessment",),
    )
    overlapping_cherry_pick = RevisionCandidate(
        strategy=PatcherStrategy.RECIPE_CHERRY_PICK,
        action=RecipeCherryPickAction(
            recipe="libssh",
            upstream_commit="commit-libssh",
            target_version="1.0",
        ),
        covered_requirements=frozenset(
            {
                ("libssh", "CVE-2025-0002"),
                ("libssh", "CVE-2025-0003"),
            }
        ),
        impact_rank=1,
        evidence=("Layer commit covers both recipes",),
    )
    single_cherry_pick = _cherry_pick("libssh", "CVE-2025-0002")
    package_upgrade = _upgrade("libssh", "CVE-2025-0003")
    layer_strategy = FakeStrategy("layer_revision_update", (layer_candidate,))
    cherry_strategy = FakeStrategy(
        "recipe_version_update_cherrypick",
        (overlapping_cherry_pick, single_cherry_pick),
    )
    upgrade_strategy = FakeStrategy("package_upgrade", (package_upgrade,))
    patcher = _patcher(layer_strategy, cherry_strategy, upgrade_strategy)

    result = patcher.patch(task, _workspace(tmp_path))

    assert result
    assert result.plan is not None
    assert result.plan.actions == (
        layer_candidate,
        single_cherry_pick,
        package_upgrade,
    )
    assert overlapping_cherry_pick not in result.plan.actions


def test_uncovered_requirement_fails_without_executing_partial_plan(
    tmp_path: Path,
) -> None:
    candidate = _cherry_pick("curl", "CVE-2025-0001")
    strategy = FakeStrategy("recipe_version_update_cherrypick", (candidate,))
    workspace = _workspace(tmp_path)
    patcher = _patcher(strategy)

    result = patcher.patch(_task(), workspace)

    assert not result
    assert strategy.executed == []
    assert result.plan is not None
    assert result.plan.uncovered_requirements == frozenset(
        {("libssh", "CVE-2025-0002")}
    )
    plan_data = json.loads(
        (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    )
    assert plan_data["succeeded"] is False
    assert plan_data["uncovered_requirements"] == [
        {"recipe": "libssh", "vulnerability_id": "CVE-2025-0002"}
    ]


def test_execution_stops_after_first_failed_action(tmp_path: Path) -> None:
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = FakeStrategy(
        "recipe_version_update_cherrypick", candidates, result=False
    )
    patcher = _patcher(strategy)

    result = patcher.patch(_task(), _workspace(tmp_path))

    assert not result
    assert strategy.executed == [candidates[0]]
    assert result.outcomes[0]["success"] is False


def test_candidate_persistence_omits_remote_url(tmp_path: Path) -> None:
    candidate = _cherry_pick("curl", "CVE-2025-0001")
    strategy = FakeStrategy("recipe_version_update_cherrypick", (candidate,))
    workspace = _workspace(tmp_path)
    patcher = _patcher(strategy)

    assert not patcher.patch(_task(), workspace)

    saved = (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    assert "fork_url" not in saved


def test_invalid_candidate_coverage_is_not_used_for_plan(tmp_path: Path) -> None:
    invalid = RevisionCandidate(
        strategy=PatcherStrategy.PACKAGE_UPGRADE,
        action=PackageUpgradeAction(recipe="not-a-requirement", target_version="2.0"),
        covered_requirements=frozenset({("other", "CVE-2025-0003")}),
        impact_rank=0,
        evidence=(),
    )
    strategy = FakeStrategy("package_upgrade", (invalid,))
    patcher = _patcher(strategy)

    result = patcher.patch(
        _task("package_upgrade"),
        _workspace(tmp_path),
    )
    assert not result
    assert result.plan is not None
    assert result.plan.candidates == (invalid,)
    assert len(result.plan.uncovered_requirements) == 2


def test_disabled_strategies_are_not_evaluated_or_executed(tmp_path: Path) -> None:
    candidate = _upgrade("curl", "CVE-2025-0001")
    strategy = FakeStrategy("package_upgrade", (candidate,))
    patcher = RevisionPatcher(
        (strategy,),
        PatcherConfig(strategies=frozenset()),
    )
    workspace = _workspace(tmp_path)

    result = patcher.patch(_task(), workspace)
    assert not result

    assert strategy.evaluated == 0
    assert strategy.executed == []
    assert list(result.unavailable_reasons) == [PatcherStrategy.RECIPE_CHERRY_PICK]
    assert next(iter(result.unavailable_reasons)) is PatcherStrategy.RECIPE_CHERRY_PICK
    saved = json.loads(
        (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    )
    assert saved["unavailable_strategies"]["recipe_version_update_cherrypick"] == [
        "recipe_version_update_cherrypick disabled for layer meta-networking"
    ]


def test_incomplete_approved_strategy_proposes_next_feasible_strategy_for_review(
    tmp_path: Path,
) -> None:
    record = RemediationRecord(
        vulnerability_id="CVE-2025-0001",
        recipe="curl",
        layer="meta-networking",
        current_version="8.0",
        first_fixed_version="8.1",
        summary="Finding",
        affected_sources=[],
        recommendation_rationale="Approved recipe update.",
        threat_model_context="",
        strategy=PatcherStrategy.RECIPE_CHERRY_PICK,
        severity="HIGH",
    )
    package_task = PackageRemediationTask(
        name="curl",
        layer="meta-networking",
        current_version="8.0",
        records={record.vulnerability_id: record},
    )
    task = LayerRemediationTask(
        name="meta-networking",
        package_tasks=[package_task],
    )
    unavailable = FakeStrategy("recipe_version_update_cherrypick", ())
    package_upgrade_candidate = _upgrade("curl", "CVE-2025-0001")
    package_upgrade = FakeStrategy(
        "package_upgrade",
        (package_upgrade_candidate,),
    )
    patcher = RevisionPatcher(
        (unavailable, package_upgrade),
        PatcherConfig(strategies=frozenset({PatcherStrategy.PACKAGE_UPGRADE})),
    )

    result = patcher.patch(task, _workspace(tmp_path))
    assert not result

    assert unavailable.evaluated == 0
    assert package_upgrade.evaluated == 0
    assert result.changes[0].strategy == "package_upgrade"
    assert record.strategy == "recipe_version_update_cherrypick"
    assert "requires human approval" in result.changes[0].reason
    assert package_upgrade.executed == []


def test_failed_revision_execution_proposes_next_strategy(tmp_path: Path) -> None:
    task = _task()
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = FakeStrategy(
        "recipe_version_update_cherrypick", candidates, result=False
    )
    result = _patcher(strategy).patch(task, _workspace(tmp_path))
    assert not result
    record = task.package_tasks[0].records["CVE-2025-0001"]
    assert record.strategy == "recipe_version_update_cherrypick"
    assert result.changes[0].strategy == "layer_revision_update"


def test_cherry_pick_requires_a_layer_scoped_writable_destination(
    tmp_path: Path,
) -> None:
    candidate = _cherry_pick("curl", "CVE-2025-0001")
    strategy = FakeStrategy("recipe_version_update_cherrypick", (candidate,))
    patcher = RevisionPatcher((strategy,))
    workspace = _workspace(tmp_path)

    assert not patcher.patch(_task(), workspace)

    assert strategy.evaluated == 0
    saved = json.loads(
        (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    )
    assert saved["unavailable_strategies"]["recipe_version_update_cherrypick"] == [
        "layer meta-networking is not configured as writable"
    ]
