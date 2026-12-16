"""Tests for applying reviewed recipe commits through layer forks."""

import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    LayerSetupConfig,
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickStrategy
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workspace import Workspace


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def cherry_pick_case(
    revision_repositories: tuple[Workspace, Path, str, str],
) -> tuple[
    Workspace,
    Path,
    LayerRemediationTask,
    RecipeCherryPickStrategy,
    Mock,
    RemediationRecord,
]:
    workspace, layer, _, target = revision_repositories
    git(layer, "config", "user.email", "test@example.com")
    git(layer, "config", "user.name", "Test")
    record = RemediationRecord(
        vulnerability_id="CVE-1",
        recipe="curl",
        layer="meta-example",
        current_version="1.0",
        first_fixed_version="2.0",
        summary="Fix",
        affected_sources=[],
        recommendation_rationale="Reviewed",
        threat_model_context="",
        strategy="recipe_version_update_cherrypick",
        severity="HIGH",
        assessment_status="affected",
        cherry_pick_commit=target,
        cherry_pick_paths=["curl.bb"],
        cherry_pick_target_version="2.0",
    )
    task = LayerRemediationTask(
        name="meta-example",
        package_tasks=[
            PackageRemediationTask("curl", "meta-example", "1.0", {"CVE-1": record})
        ],
    )
    task.feature_branch = "bb-remediate/product-fix"
    client = GitClient()
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo(task.name, layer, 5)]
    resolver = LayerSetupManager(client, layers, LayerSetupConfig())
    config = PatcherConfig(
        upstream_layers={task.name: UpstreamLayerPatcherConfig(writable=True)}
    )
    recipes = Mock(spec=Bitbake)
    recipes.get_recipe_source_and_version.return_value = (layer / "curl.bb", "1.0")
    recipes.verify_recipe_versions.return_value = (
        "curl: 2.0; version requirements passed",
    )
    recipes.build.return_value = True
    return (
        workspace,
        layer,
        task,
        RecipeCherryPickStrategy(client, resolver, recipes, config),
        recipes,
        record,
    )


def test_reviewed_recipe_commit_is_published_and_pinned(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, recipes, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    outcome = strategy.execute(candidate, task, workspace)
    assert outcome.succeeded, outcome.reason
    revision = git(layer, "rev-parse", "HEAD")
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == revision
    )
    assert git(workspace.root, "status", "--porcelain") == ""
    recipes.verify_recipe_versions.assert_called_once_with(
        workspace,
        layer,
        {"curl": ["2.0"]},
        expected_versions={"curl": "2.0"},
    )
    recipes.build.assert_called_once_with(workspace, "curl")
    assert revision in git(workspace.root.parent / "source", "show-ref")


def test_recipe_commit_requires_reviewed_exact_paths(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, record = cherry_pick_case
    record.cherry_pick_paths = ["other.bb"]
    evaluation = strategy.evaluate(task, workspace)
    assert not evaluation.candidates
    assert "do not match" in evaluation.unavailable_reasons[0]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("assessment_status", "not_affected"),
        ("strategy", "layer_revision_update"),
        ("first_fixed_version", ""),
    ],
)
def test_recipe_commit_ignores_inapplicable_requirements(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
    field: str,
    value: str,
) -> None:
    workspace, _, task, strategy, _, record = cherry_pick_case
    setattr(record, field, value)

    assert not strategy.evaluate(task, workspace).candidates


def test_recipe_commit_validates_all_covered_fixed_versions(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, recipes, record = cherry_pick_case
    task.package_tasks[0].records["CVE-2"] = replace(
        record, vulnerability_id="CVE-2", first_fixed_version="1.5"
    )

    candidate = strategy.evaluate(task, workspace).candidates[0]
    outcome = strategy.execute(candidate, task, workspace)

    assert candidate.covered_requirements == {("curl", "CVE-1"), ("curl", "CVE-2")}
    assert outcome.succeeded, outcome.reason
    recipes.verify_recipe_versions.assert_called_once_with(
        workspace,
        layer,
        {"curl": ["2.0", "1.5"]},
        expected_versions={"curl": "2.0"},
    )


def test_failed_recipe_build_never_publishes_or_pins(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, recipes, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    recipes.build.return_value = False
    outcome = strategy.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert "BitBake build failed" in outcome.reason
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert "refs/heads/bb-remediate/" not in git(
        workspace.root.parent / "source", "show-ref"
    )
