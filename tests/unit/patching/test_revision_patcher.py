import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.patcher_config import (
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateAction,
    PackageUpgradeAction,
    RecipeCherryPickAction,
    RevisionCandidate,
    FirstFixedVersionRevision,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import (
    LayerPackageVersion,
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workspace import Workspace


class FakeStrategy:
    def __init__(
        self,
        name: str,
        candidates: tuple[RevisionCandidate, ...],
        *,
        result: bool = True,
    ) -> None:
        self.name = name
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
        packages=[
            LayerPackageVersion(
                recipe="curl",
                current_version="8.0",
                first_fixed_versions={"CVE-2025-0001": "8.1"},
                strategies={"CVE-2025-0001": strategy},
            ),
            LayerPackageVersion(
                recipe="libssh",
                current_version="0.9",
                first_fixed_versions={"CVE-2025-0002": "1.0"},
                strategies={"CVE-2025-0002": strategy},
            ),
        ],
        remediation_record=LayerRemediationRecord(
            layer="meta-networking",
            current_revision="base",
            recommended_revision="fixed",
            rationale="Addresses the reviewed requirements",
            side_effects="None known",
            affected_vulnerabilities=["CVE-2025-0001", "CVE-2025-0002"],
        ),
    )


def _cherry_pick(
    recipe: str,
    vulnerability_id: str,
    *,
    impact_rank: int = 1,
) -> RevisionCandidate:
    return RevisionCandidate(
        strategy="recipe_version_update_cherrypick",
        action=RecipeCherryPickAction(
            recipe=recipe,
            upstream_commit=f"commit-{recipe}",
            target_version="1.0",
            fork_url="https://user:secret@example.com/layer.git",
        ),
        covered_requirements=frozenset({(recipe, vulnerability_id)}),
        impact_rank=impact_rank,
        evidence=("upstream version bump",),
    )


def _layer_update(impact_rank: int = 5) -> RevisionCandidate:
    return RevisionCandidate(
        strategy="layer_revision_update",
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
        strategy="package_upgrade",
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
                "meta-networking": UpstreamLayerPatcherConfig(
                    fork_url="https://example.com/layer.git"
                )
            }
        ),
    )


def _with_package_records(task: LayerRemediationTask) -> LayerRemediationTask:
    for package in task.packages:
        records = {
            finding: RemediationRecord(
                vulnerability_id=finding, recipe=package.recipe, layer=task.name,
                current_version=package.current_version, first_fixed_version=version,
                summary="summary", affected_sources=[], recommendation_rationale="reason",
                threat_model_context="context", strategy=package.strategies[finding],
                severity="HIGH",
            )
            for finding, version in package.first_fixed_versions.items()
        }
        task.package_tasks.append(
            PackageRemediationTask(package.recipe, task.name, package.current_version, records)
        )
    return task


class ReportingStrategy(FakeStrategy):
    def __init__(self, candidates, evaluation=(), outcomes=()):
        super().__init__("recipe_version_update_cherrypick", candidates)
        self.revisions = evaluation
        self.outcomes = iter(outcomes)

    def evaluate(self, task, workspace):
        self.evaluated += 1
        return StrategyEvaluation(self.candidates, fixed_version_revisions=self.revisions)

    def execute(self, candidate, task, workspace):
        self.executed.append(candidate)
        return next(self.outcomes, StrategyOutcome(True))


@pytest.mark.parametrize("version", ["8.2+git${SRCPV}", "", "8.0", "1:2.0+gitAUTOINC"])
def test_evaluation_changed_fixed_version_requires_review(tmp_path, version):
    task = _with_package_records(_task())
    report = FirstFixedVersionRevision("curl", "CVE-2025-0001", version)
    strategy = ReportingStrategy((_cherry_pick("curl", "CVE-2025-0001"),), (report,))
    assert not _patcher(strategy).patch(task, _workspace(tmp_path))
    assert task.packages[0].first_fixed_versions["CVE-2025-0001"] == version
    package = task.package_tasks[0]
    assert package.records["CVE-2025-0001"].first_fixed_version == version
    assert package.fixed_version_review_originals == {"CVE-2025-0001": "8.1"}
    assert package.strategy_review_needed and task.strategy_review_needed
    assert not strategy.executed


def test_unchanged_fixed_version_does_not_trigger_review(tmp_path):
    task = _with_package_records(_task())
    candidates = (_cherry_pick("curl", "CVE-2025-0001"),
                  _cherry_pick("libssh", "CVE-2025-0002"))
    strategy = ReportingStrategy(candidates, (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "8.1"),
    ))
    assert _patcher(strategy).patch(task, _workspace(tmp_path))
    assert len(strategy.executed) == 2
    assert not task.strategy_review_needed


@pytest.mark.parametrize("reports,missing", [
    ((FirstFixedVersionRevision("unknown", "CVE-2025-0001", "9"),), False),
    ((FirstFixedVersionRevision("curl", "CVE-2025-0001", "  "),), False),
    ((FirstFixedVersionRevision("curl", "CVE-2025-0001", "9\n"),), False),
    ((FirstFixedVersionRevision("curl", "CVE-2025-0001", None),), False),
    ((FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),
      FirstFixedVersionRevision("curl", "CVE-2025-0001", "10")), False),
    ((FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),), True),
])
def test_invalid_reports_fail_closed_without_partial_update(tmp_path, reports, missing):
    task = _with_package_records(_task())
    if missing:
        task.package_tasks[0].records.clear()
    strategy = ReportingStrategy((_cherry_pick("curl", "CVE-2025-0001"),), reports)
    assert not _patcher(strategy).patch(task, _workspace(tmp_path))
    assert task.packages[0].first_fixed_versions["CVE-2025-0001"] == "8.1"
    assert not task.strategy_review_needed
    assert not strategy.executed


def test_execution_revision_stops_remaining_actions(tmp_path):
    task = _with_package_records(_task())
    candidates = (_cherry_pick("curl", "CVE-2025-0001"),
                  _cherry_pick("libssh", "CVE-2025-0002"))
    strategy = ReportingStrategy(candidates, outcomes=(
        StrategyOutcome(True, fixed_version_revisions=(
            FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),
        )),
    ))
    patcher = _patcher(strategy)
    assert not patcher.patch(task, _workspace(tmp_path))
    assert len(strategy.executed) == 1
    assert task.package_tasks[0].strategy_review_needed
    assert not patcher.last_outcomes[0]["success"]


@pytest.mark.parametrize("version,should_succeed", [("8.1", True), (" \n", False)])
def test_execution_unchanged_or_invalid_report(tmp_path, version, should_succeed):
    task = _with_package_records(_task())
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = ReportingStrategy(candidates, outcomes=(
        StrategyOutcome(True, fixed_version_revisions=(
            FirstFixedVersionRevision("curl", "CVE-2025-0001", version),
        )),
    ))
    assert _patcher(strategy).patch(task, _workspace(tmp_path)) is should_succeed
    assert len(strategy.executed) == (2 if should_succeed else 1)
    assert not task.strategy_review_needed


def test_initial_fixed_version_is_a_revision(tmp_path):
    task = _task()
    task.packages[0].first_fixed_versions["CVE-2025-0001"] = ""
    _with_package_records(task)
    strategy = ReportingStrategy((), (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "8.1"),
    ))
    assert not _patcher(strategy).patch(task, _workspace(tmp_path))
    assert task.package_tasks[0].fixed_version_review_originals == {"CVE-2025-0001": ""}


def test_conflicting_reports_from_different_strategies_fail_atomically(tmp_path):
    task = _with_package_records(_task())
    task.packages[1].strategies["CVE-2025-0002"] = "package_upgrade"
    first = ReportingStrategy((), (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),
    ))
    second = ReportingStrategy((), (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "10"),
    ))
    second.name = "package_upgrade"
    assert not _patcher(first, second).patch(task, _workspace(tmp_path))
    assert task.packages[0].first_fixed_versions["CVE-2025-0001"] == "8.1"
    assert not task.strategy_review_needed


def test_fallback_discovery_also_requires_fixed_version_review(tmp_path):
    task = _with_package_records(_task())
    approved = FakeStrategy("recipe_version_update_cherrypick", ())
    fallback = ReportingStrategy((), (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),
    ))
    fallback.name = "package_upgrade"
    assert not _patcher(approved, fallback).patch(task, _workspace(tmp_path))
    assert task.package_tasks[0].records["CVE-2025-0001"].first_fixed_version == "9"
    assert task.package_tasks[0].records["CVE-2025-0001"].strategy == approved.name
    assert task.strategy_review_needed
    assert not fallback.executed


def test_concurrent_retries_do_not_execute_unreviewed_task(tmp_path):
    task = _with_package_records(_task())
    strategy = ReportingStrategy((), (
        FirstFixedVersionRevision("curl", "CVE-2025-0001", "9"),
    ))
    patcher = _patcher(strategy)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(
            lambda index: patcher.patch(task, _workspace(tmp_path / str(index))),
            range(2),
        ))
    assert results == [False, False]
    assert strategy.evaluated == 1
    assert not strategy.executed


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

    assert patcher.patch(_task("layer_revision_update"), _workspace(tmp_path))

    assert patcher.last_plan is not None
    assert patcher.last_plan.actions == (layer_candidate,)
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

    assert patcher.patch(_task(), _workspace(tmp_path))

    assert patcher.last_plan is not None
    assert patcher.last_plan.actions == cherry_picks
    assert cherry_strategy.evaluated == 1
    assert cherry_strategy.executed == list(cherry_picks)
    assert layer_strategy.evaluated == 0
    assert layer_strategy.executed == []


def test_plan_does_not_select_overlapping_candidate_coverage(tmp_path: Path) -> None:
    task = LayerRemediationTask(
        name="meta-networking",
        packages=[
            LayerPackageVersion(
                recipe="curl",
                current_version="8.0",
                first_fixed_versions={"CVE-2025-0001": "8.1"},
                strategies={"CVE-2025-0001": "layer_revision_update"},
            ),
            LayerPackageVersion(
                recipe="libssh",
                current_version="0.9",
                first_fixed_versions={
                    "CVE-2025-0002": "1.0",
                    "CVE-2025-0003": "1.1",
                },
                strategies={
                    "CVE-2025-0002": "recipe_version_update_cherrypick",
                    "CVE-2025-0003": "package_upgrade",
                },
            ),
        ],
        remediation_record=LayerRemediationRecord(
            layer="meta-networking",
            current_revision="base",
            recommended_revision="fixed",
            rationale="Addresses the reviewed requirements",
            side_effects="None known",
            affected_vulnerabilities=["CVE-2025-0001"],
        ),
    )
    layer_candidate = RevisionCandidate(
        strategy="layer_revision_update",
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
        strategy="recipe_version_update_cherrypick",
        action=RecipeCherryPickAction(
            recipe="libssh",
            upstream_commit="commit-libssh",
            target_version="1.0",
            fork_url="https://example.com/layer.git",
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

    assert patcher.patch(task, _workspace(tmp_path))

    assert patcher.last_plan is not None
    assert patcher.last_plan.actions == (
        layer_candidate,
        single_cherry_pick,
        package_upgrade,
    )
    assert overlapping_cherry_pick not in patcher.last_plan.actions


def test_uncovered_requirement_fails_without_executing_partial_plan(
    tmp_path: Path,
) -> None:
    candidate = _cherry_pick("curl", "CVE-2025-0001")
    strategy = FakeStrategy("recipe_version_update_cherrypick", (candidate,))
    workspace = _workspace(tmp_path)
    patcher = _patcher(strategy)

    assert not patcher.patch(_task(), workspace)

    assert strategy.executed == []
    assert patcher.last_plan is not None
    assert patcher.last_plan.uncovered_requirements == frozenset(
        {("libssh", "CVE-2025-0002")}
    )
    plan_data = json.loads(
        (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    )
    assert plan_data["succeeded"] is False
    assert plan_data["uncovered_requirements"] == [
        {"recipe": "libssh", "vulnerability_id": "CVE-2025-0002"}
    ]


def test_revision_patcher_rejects_missing_approved_layer_record(
    tmp_path: Path,
) -> None:
    task = _task("layer_revision_update")
    task.remediation_record = None
    strategy = FakeStrategy("recipe_version_update_cherrypick", ())

    assert not _patcher(strategy).patch(task, _workspace(tmp_path))
    assert strategy.evaluated == 0


def test_revision_patcher_rejects_layer_revision_outside_approved_record(
    tmp_path: Path,
) -> None:
    task = _task("layer_revision_update")
    task.remediation_record.recommended_revision = "other"
    candidate = _layer_update()
    strategy = FakeStrategy("layer_revision_update", (candidate,))
    workspace = _workspace(tmp_path)

    assert not _patcher(strategy).patch(task, workspace)
    assert strategy.executed == []
    assert strategy.evaluated == 1


def test_execution_stops_after_first_failed_action(tmp_path: Path) -> None:
    candidates = (
        _cherry_pick("curl", "CVE-2025-0001"),
        _cherry_pick("libssh", "CVE-2025-0002"),
    )
    strategy = FakeStrategy(
        "recipe_version_update_cherrypick", candidates, result=False
    )
    patcher = _patcher(strategy)

    assert not patcher.patch(_task(), _workspace(tmp_path))

    assert strategy.executed == [candidates[0]]
    assert patcher.last_outcomes[0]["success"] is False


def test_candidate_persistence_redacts_fork_credentials(tmp_path: Path) -> None:
    candidate = _cherry_pick("curl", "CVE-2025-0001")
    strategy = FakeStrategy("recipe_version_update_cherrypick", (candidate,))
    workspace = _workspace(tmp_path)
    patcher = _patcher(strategy)

    assert not patcher.patch(_task(), workspace)

    saved = (workspace.state_dir / "revision-plan.json").read_text(encoding="utf-8")
    assert "secret" not in saved
    assert "https://example.com/layer.git" in saved


def test_invalid_candidate_coverage_is_not_used_for_plan(tmp_path: Path) -> None:
    invalid = RevisionCandidate(
        strategy="package_upgrade",
        action=PackageUpgradeAction(recipe="not-a-requirement", target_version="2.0"),
        covered_requirements=frozenset({("other", "CVE-2025-0003")}),
        impact_rank=0,
        evidence=(),
    )
    strategy = FakeStrategy("package_upgrade", (invalid,))
    patcher = _patcher(strategy)

    assert not patcher.patch(
        _task("package_upgrade"),
        _workspace(tmp_path),
    )
    assert patcher.last_plan is not None
    assert patcher.last_plan.candidates == (invalid,)
    assert len(patcher.last_plan.uncovered_requirements) == 2


def test_disabled_strategies_are_not_evaluated_or_executed(tmp_path: Path) -> None:
    candidate = _upgrade("curl", "CVE-2025-0001")
    strategy = FakeStrategy("package_upgrade", (candidate,))
    patcher = RevisionPatcher(
        (strategy,),
        PatcherConfig(strategies=frozenset()),
    )
    workspace = _workspace(tmp_path)

    assert not patcher.patch(_task(), workspace)

    assert strategy.evaluated == 0
    assert strategy.executed == []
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
        strategy="recipe_version_update_cherrypick",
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
        packages=[
            LayerPackageVersion(
                recipe="curl",
                current_version="8.0",
                first_fixed_versions={"CVE-2025-0001": "8.1"},
                strategies={"CVE-2025-0001": "recipe_version_update_cherrypick"},
            )
        ],
        remediation_record=LayerRemediationRecord(
            layer="meta-networking",
            current_revision="base",
            recommended_revision="fixed",
            rationale="Addresses the reviewed requirement",
            side_effects="None known",
            affected_vulnerabilities=["CVE-2025-0001"],
        ),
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
        PatcherConfig(strategies=frozenset({"package_upgrade"})),
    )

    assert not patcher.patch(task, _workspace(tmp_path))

    assert unavailable.evaluated == 0
    assert package_upgrade.evaluated == 1
    assert task.strategy_review_needed
    assert package_task.strategy_review_needed
    assert record.strategy == "package_upgrade"
    assert "requiring human approval" in record.recommendation_rationale
    assert package_upgrade.executed == []


def test_cherry_pick_requires_a_layer_scoped_fork_url(tmp_path: Path) -> None:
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
        "fork URL missing for layer meta-networking"
    ]


def test_revision_patcher_diagnostics_are_isolated_between_workers() -> None:
    patcher = _patcher()
    barrier = Barrier(2)

    def diagnostics_for(name: str) -> dict[str, tuple[str, ...]]:
        patcher.unavailable_reasons = {name: (f"{name} unavailable",)}
        barrier.wait()
        return patcher.unavailable_reasons

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(diagnostics_for, "first")
        second = executor.submit(diagnostics_for, "second")

    assert first.result() == {"first": ("first unavailable",)}
    assert second.result() == {"second": ("second unavailable",)}
