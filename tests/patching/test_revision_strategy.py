from pathlib import Path

from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateAction,
    LayerRevisionUpdateStrategy,
    PackageUpgradeStrategy,
    RecipeCherryPickAction,
    RecipeCherryPickStrategy,
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerPackageVersion, LayerRemediationTask
from bb_remediate.workspace import Workspace


class FakeOperations:
    def __init__(
        self,
        evaluation: StrategyEvaluation,
        outcome: StrategyOutcome,
    ) -> None:
        self.evaluation = evaluation
        self.outcome = outcome
        self.executed: list[RevisionCandidate] = []

    def evaluate(
        self,
        _task: LayerRemediationTask,
        _workspace: Workspace,
    ) -> StrategyEvaluation:
        return self.evaluation

    def execute(
        self,
        candidate: RevisionCandidate,
        _task: LayerRemediationTask,
        _workspace: Workspace,
    ) -> StrategyOutcome:
        self.executed.append(candidate)
        return self.outcome


def _task() -> LayerRemediationTask:
    return LayerRemediationTask(
        name="meta-oe",
        packages=[
            LayerPackageVersion(
                recipe="curl",
                current_version="8.0",
                first_fixed_versions={"CVE-2025-0001": "8.1"},
                strategies={"CVE-2025-0001": "layer_revision_update"},
            )
        ],
    )


def _workspace(tmp_path: Path) -> Workspace:
    return Workspace(tmp_path, tmp_path, tmp_path / "state", {})


def test_unconfigured_strategy_reports_unavailable_reason(
    tmp_path: Path,
) -> None:
    result = RecipeCherryPickStrategy().evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (
        "recipe_version_update_cherrypick has no strategy operations configured",
    )


def test_package_upgrade_requires_configured_sbom_artifact_path(
    tmp_path: Path,
) -> None:
    result = PackageUpgradeStrategy().evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (
        "build_sbom_path is required for package-upgrade SBOM verification",
    )


def test_strategy_delegates_candidate_evaluation_and_execution(
    tmp_path: Path,
) -> None:
    candidate = RevisionCandidate(
        strategy="layer_revision_update",
        action=LayerRevisionUpdateAction(
            base_revision="base",
            target_revision="fixed",
            impact_assessment="Reviewed.",
        ),
        covered_requirements=frozenset({("curl", "CVE-2025-0001")}),
        impact_rank=10,
        evidence=("Layer assessment",),
    )
    operations = FakeOperations(
        StrategyEvaluation(candidates=(candidate,)),
        StrategyOutcome(
            succeeded=True,
            reason="Layer revision pinned and recipe built",
            evidence=("build: curl",),
        ),
    )
    strategy = LayerRevisionUpdateStrategy(operations)
    workspace = _workspace(tmp_path)

    assert strategy.evaluate(_task(), workspace) == StrategyEvaluation(
        candidates=(candidate,)
    )
    outcome = strategy.execute(candidate, _task(), workspace)

    assert outcome.succeeded
    assert operations.executed == [candidate]


def test_strategy_does_not_execute_candidate_owned_by_another_strategy(
    tmp_path: Path,
) -> None:
    candidate = RevisionCandidate(
        strategy="recipe_version_update_cherrypick",
        action=RecipeCherryPickAction(
            recipe="curl",
            upstream_commit="commit",
            target_version="8.1",
            fork_url="ssh://example.com/team/meta-oe.git",
        ),
        covered_requirements=frozenset({("curl", "CVE-2025-0001")}),
        impact_rank=1,
        evidence=(),
    )
    operations = FakeOperations(
        StrategyEvaluation(candidates=(candidate,)),
        StrategyOutcome(succeeded=True),
    )
    strategy = LayerRevisionUpdateStrategy(operations)

    outcome = strategy.execute(candidate, _task(), _workspace(tmp_path))

    assert not outcome.succeeded
    assert operations.executed == []
