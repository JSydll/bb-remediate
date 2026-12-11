"""Tests for applying reviewed layer revisions."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import LayerSetupResolver
from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.layer_revision_operations import LayerRevisionOperations
from bb_remediate.patching.patcher_config import (
    LayerSetupConfig,
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.patching.recipe_cherry_pick_operations import (
    RecipeCherryPickOperations,
)
from bb_remediate.tasks import (
    LayerPackageVersion,
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workspace import Workspace


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def revision_case(
    tmp_path: Path,
) -> tuple[Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock]:
    source = tmp_path / "source"
    product = tmp_path / "product"
    source.mkdir()
    product.mkdir()
    for path in (source, product):
        git(path, "init", "-q")
        git(path, "config", "user.email", "test@example.com")
        git(path, "config", "user.name", "Test")
    (source / "curl.bb").write_text("old", encoding="utf-8")
    git(source, "add", "curl.bb")
    git(source, "commit", "-qm", "old")
    first = git(source, "rev-parse", "HEAD")
    (source / "curl.bb").write_text("fixed", encoding="utf-8")
    git(source, "commit", "-qam", "fixed")
    target = git(source, "rev-parse", "HEAD")
    git(
        product,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(source),
        "layers/meta",
    )
    layer = product / "layers/meta"
    git(layer, "checkout", "-q", "--detach", first)
    git(product, "add", ".gitmodules", "layers/meta")
    git(product, "commit", "-qm", "add layer")
    workspace = Workspace(product, product, product / ".state", {})
    record = LayerRemediationRecord(
        layer="meta-example",
        current_revision=first,
        recommended_revision=target,
        rationale="Reviewed fix",
        side_effects="Reviewed layer changes",
        affected_vulnerabilities=["CVE-1"],
    )
    task = LayerRemediationTask(
        name="meta-example",
        packages=[
            LayerPackageVersion(
                recipe="curl",
                current_version="1.0",
                first_fixed_versions={"CVE-1": "2.0"},
                strategies={"CVE-1": "layer_revision_update"},
            )
        ],
        remediation_record=record,
    )
    client = GitClient()
    bitbake_layers = Mock(spec=BitbakeLayers)
    bitbake_layers.show_layers.return_value = [LayerInfo(task.name, layer, 5)]
    resolver = LayerSetupResolver(client, bitbake_layers, LayerSetupConfig())
    recipes = Mock(spec=BitbakeRecipes)
    recipes.verify.return_value = ("curl: 2.0; build passed",)
    return (
        workspace,
        layer,
        task,
        LayerRevisionOperations(client, resolver, recipes),
        recipes,
    )


def test_reviewed_layer_revision_is_validated_and_committed(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, operations, recipes = revision_case
    candidate = operations.evaluate(task, workspace).candidates[0]
    outcome = operations.execute(candidate, task, workspace)
    assert outcome.succeeded
    assert (
        git(layer, "rev-parse", "HEAD") == task.remediation_record.recommended_revision
    )
    assert git(workspace.root, "status", "--porcelain") == ""
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == task.remediation_record.recommended_revision
    )
    recipes.verify.assert_called_once_with(workspace, layer, {"curl": ["2.0"]})


def test_failed_recipe_validation_does_not_commit_pin(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, _, task, operations, recipes = revision_case
    candidate = operations.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    recipes.verify.side_effect = RuntimeError("recipe version is too old")
    outcome = operations.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert "too old" in outcome.reason
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert git(workspace.root, "diff", "--cached", "--name-only") == ""


def test_unadvertised_reviewed_revision_is_unavailable(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, _, task, operations, _ = revision_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    evaluation = operations.evaluate(task, workspace)
    assert not evaluation.candidates
    assert "not an advertised" in evaluation.unavailable_reasons[0]


def _cherry_pick_case(
    workspace: Workspace,
    layer: Path,
    task: LayerRemediationTask,
    recipes: Mock,
) -> tuple[RecipeCherryPickOperations, RemediationRecord]:
    git(layer, "config", "user.email", "test@example.com")
    git(layer, "config", "user.name", "Test")
    record = RemediationRecord(
        vulnerability_id="CVE-1",
        recipe="curl",
        layer=task.name,
        current_version="1.0",
        first_fixed_version="2.0",
        summary="Fix",
        affected_sources=[],
        recommendation_rationale="Reviewed",
        threat_model_context="",
        strategy="recipe_version_update_cherrypick",
        severity="HIGH",
        upstream_commit=task.remediation_record.recommended_revision,
        cherry_pick_paths=["curl.bb"],
        cherry_pick_target_version="2.0",
    )
    task.packages[0].strategies["CVE-1"] = record.strategy
    task.package_tasks = [
        PackageRemediationTask("curl", task.name, "1.0", {"CVE-1": record})
    ]
    task.feature_branch = "bb-remediate/product-fix"
    client = GitClient()
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo(task.name, layer, 5)]
    resolver = LayerSetupResolver(client, layers, LayerSetupConfig())
    config = PatcherConfig(
        upstream_layers={task.name: UpstreamLayerPatcherConfig(fork=True)}
    )
    recipes.recipe_metadata.return_value = (layer / "curl.bb", "1.0")
    return RecipeCherryPickOperations(client, resolver, recipes, config), record


def test_reviewed_recipe_commit_is_published_and_pinned(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, _, recipes = revision_case
    operations, _ = _cherry_pick_case(workspace, layer, task, recipes)
    candidate = operations.evaluate(task, workspace).candidates[0]
    outcome = operations.execute(candidate, task, workspace)
    assert outcome.succeeded, outcome.reason
    revision = git(layer, "rev-parse", "HEAD")
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == revision
    )
    assert git(workspace.root, "status", "--porcelain") == ""
    recipes.verify.assert_called_once_with(
        workspace,
        layer,
        {"curl": ["2.0"]},
        expected_versions={"curl": "2.0"},
    )
    assert revision in git(workspace.root.parent / "source", "show-ref")


def test_recipe_commit_requires_reviewed_exact_paths(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, _, recipes = revision_case
    operations, record = _cherry_pick_case(workspace, layer, task, recipes)
    record.cherry_pick_paths = ["other.bb"]
    evaluation = operations.evaluate(task, workspace)
    assert not evaluation.candidates
    assert "do not match" in evaluation.unavailable_reasons[0]


def test_failed_recipe_build_never_publishes_or_pins(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, _, recipes = revision_case
    operations, _ = _cherry_pick_case(workspace, layer, task, recipes)
    candidate = operations.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    recipes.verify.side_effect = RuntimeError("build failed")
    outcome = operations.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert "build failed" in outcome.reason
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert "refs/heads/bb-remediate/" not in git(
        workspace.root.parent / "source", "show-ref"
    )
