"""Tests for the product-owned package upgrade strategy."""

from pathlib import Path

from bb_remediate.patching.package_upgrade_strategy import (
    PackageUpgradeAction,
    PackageUpgradeStrategy,
)
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    StrategyOutcome,
)
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


def _task() -> LayerRemediationTask:
    return LayerRemediationTask(name="meta-oe")


def _workspace(tmp_path: Path) -> Workspace:
    return Workspace(tmp_path, tmp_path, tmp_path / "state", {})


def test_unimplemented_strategy_reports_unavailable_reason(tmp_path: Path) -> None:
    strategy = PackageUpgradeStrategy(build_sbom_path=Path("build.sbom"))

    result = strategy.evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (
        "package_upgrade strategy is not implemented",
    )


def test_package_upgrade_requires_configured_sbom_artifact_path(
    tmp_path: Path,
) -> None:
    result = PackageUpgradeStrategy().evaluate(_task(), _workspace(tmp_path))

    assert result.candidates == ()
    assert result.unavailable_reasons == (
        "build_sbom_path is required for package-upgrade SBOM verification",
    )


def test_unimplemented_strategy_fails_closed_on_owned_candidate(
    tmp_path: Path,
) -> None:
    strategy = PackageUpgradeStrategy(build_sbom_path=Path("build.sbom"))
    candidate = RevisionCandidate(
        strategy=PatcherStrategy.PACKAGE_UPGRADE,
        action=PackageUpgradeAction(recipe="curl", target_version="8.1"),
        covered_requirements=frozenset({("curl", "CVE-2025-0001")}),
        impact_rank=10,
        evidence=(),
    )

    outcome = strategy.execute(candidate, _task(), _workspace(tmp_path))

    assert outcome == StrategyOutcome(
        succeeded=False,
        reason="package_upgrade strategy is not implemented",
    )
