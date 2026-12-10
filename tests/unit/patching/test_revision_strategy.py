from pathlib import Path

import pytest

from bb_remediate.patching.revision_strategy import (
    LayerRevisionUpdateAction,
    LayerRevisionUpdateStrategy,
    PackageUpgradeAction,
    PackageUpgradeStrategy,
    RecipeCherryPickAction,
    RecipeCherryPickStrategy,
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerPackageVersion, LayerRemediationTask
from bb_remediate.workspace import Workspace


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


@pytest.mark.parametrize(
    ("strategy", "name"),
    [
        (RecipeCherryPickStrategy(), "recipe_version_update_cherrypick"),
        (LayerRevisionUpdateStrategy(), "layer_revision_update"),
        (PackageUpgradeStrategy(build_sbom_path=Path("build.sbom")), "package_upgrade"),
    ],
)
def test_unimplemented_strategy_reports_unavailable_reason(
    strategy: (
        RecipeCherryPickStrategy
        | LayerRevisionUpdateStrategy
        | PackageUpgradeStrategy
    ),
    name: str,
    tmp_path: Path,
) -> None:
    result = strategy.evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (f"{name} strategy is not implemented",)


def test_package_upgrade_requires_configured_sbom_artifact_path(
    tmp_path: Path,
) -> None:
    result = PackageUpgradeStrategy().evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (
        "build_sbom_path is required for package-upgrade SBOM verification",
    )


@pytest.mark.parametrize(
    ("strategy", "name", "action"),
    [
        (
            RecipeCherryPickStrategy(),
            "recipe_version_update_cherrypick",
            RecipeCherryPickAction(
                recipe="curl",
                upstream_commit="commit",
                target_version="8.1",
                fork_url="ssh://example.com/team/meta-oe.git",
            ),
        ),
        (
            LayerRevisionUpdateStrategy(),
            "layer_revision_update",
            LayerRevisionUpdateAction(
                base_revision="base",
                target_revision="fixed",
                impact_assessment="Reviewed.",
            ),
        ),
        (
            PackageUpgradeStrategy(build_sbom_path=Path("build.sbom")),
            "package_upgrade",
            PackageUpgradeAction(recipe="curl", target_version="8.1"),
        ),
    ],
)
def test_unimplemented_strategy_fails_closed_on_owned_candidate(
    strategy: (
        RecipeCherryPickStrategy
        | LayerRevisionUpdateStrategy
        | PackageUpgradeStrategy
    ),
    name: str,
    action: RecipeCherryPickAction | LayerRevisionUpdateAction | PackageUpgradeAction,
    tmp_path: Path,
) -> None:
    candidate = RevisionCandidate(
        strategy=name,
        action=action,
        covered_requirements=frozenset({("curl", "CVE-2025-0001")}),
        impact_rank=10,
        evidence=(),
    )
    outcome = strategy.execute(candidate, _task(), _workspace(tmp_path))

    assert outcome == StrategyOutcome(
        succeeded=False,
        reason=f"{name} strategy is not implemented",
    )


@pytest.mark.parametrize(
    ("strategy", "name"),
    [
        (RecipeCherryPickStrategy(), "recipe_version_update_cherrypick"),
        (LayerRevisionUpdateStrategy(), "layer_revision_update"),
        (PackageUpgradeStrategy(build_sbom_path=Path("build.sbom")), "package_upgrade"),
    ],
)
def test_strategy_does_not_execute_candidate_owned_by_another_strategy(
    strategy: (
        RecipeCherryPickStrategy
        | LayerRevisionUpdateStrategy
        | PackageUpgradeStrategy
    ),
    name: str,
    tmp_path: Path,
) -> None:
    candidate = RevisionCandidate(
        strategy="another_strategy",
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
    outcome = strategy.execute(candidate, _task(), _workspace(tmp_path))

    assert outcome == StrategyOutcome(
        succeeded=False,
        reason=f"Candidate does not belong to {name}",
    )
