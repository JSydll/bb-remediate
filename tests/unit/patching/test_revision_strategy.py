"""Tests for revision strategy contracts."""

from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching.layer_revision_update_strategy import (
    LayerRevisionUpdateStrategy,
)
from bb_remediate.patching.package_upgrade_strategy import PackageUpgradeStrategy
from bb_remediate.patching.patcher_config import PatcherConfig
from bb_remediate.patching.recipe_cherrypick_strategy import (
    RecipeCherryPickAction,
    RecipeCherryPickStrategy,
)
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


@pytest.mark.parametrize(
    ("strategy", "name"),
    [
        (
            RecipeCherryPickStrategy(
                Mock(spec=GitClient),
                Mock(spec=LayerSetupManager),
                Mock(spec=Bitbake),
                PatcherConfig(),
            ),
            "recipe_version_update_cherrypick",
        ),
        (
            LayerRevisionUpdateStrategy(
                Mock(spec=GitClient), Mock(spec=LayerSetupManager), Mock(spec=Bitbake)
            ),
            "layer_revision_update",
        ),
        (PackageUpgradeStrategy(build_sbom_path=Path("build.sbom")), "package_upgrade"),
    ],
)
def test_strategy_does_not_execute_candidate_owned_by_another_strategy(
    strategy: (
        RecipeCherryPickStrategy | LayerRevisionUpdateStrategy | PackageUpgradeStrategy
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
