"""Tests for applying reviewed layer revisions."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import LayerSetupResolver
from bb_remediate.adapters.layer_setup_sync import LayerSetupSync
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
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace
from bb_remediate.workspace_manager import WorkspaceManager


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


def test_collecting_multiple_layer_commits_and_synchronizing(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, operations, _ = revision_case
    root = workspace.root
    source = root.parent / "source"
    first = task.remediation_record.current_revision
    second = task.remediation_record.recommended_revision
    git(root, "branch", "staging")
    git(root, "switch", "-qc", "feature")
    git(layer, "checkout", "-q", "--detach", second)
    git(root, "add", "layers/meta")
    git(root, "commit", "-qm", "first pin")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    third = git(source, "rev-parse", "HEAD")
    git(layer, "fetch", "-q", "origin")
    git(layer, "checkout", "-q", "--detach", third)
    git(root, "add", "layers/meta")
    git(root, "commit", "-qm", "second pin")
    git(root, "switch", "-q", "staging")
    sync = LayerSetupSync(GitClient(), operations.resolver)
    sync.synchronize(workspace, task.name)
    assert git(layer, "rev-parse", "HEAD") == first
    assert GitClient().cherry_pick_branch(root, "feature", "master")
    sync.synchronize(workspace, task.name)
    assert git(layer, "rev-parse", "HEAD") == third
    assert git(root, "status", "--porcelain") == ""


def test_workspace_collects_multiple_layer_pins_and_restores_both_checkouts(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, operations, _ = revision_case
    root = workspace.root
    second_source = root.parent / "second-source"
    second_source.mkdir()
    git(second_source, "init", "-q")
    git(second_source, "config", "user.email", "test@example.com")
    git(second_source, "config", "user.name", "Test")
    (second_source / "recipe.bb").write_text("old", encoding="utf-8")
    git(second_source, "add", "recipe.bb")
    git(second_source, "commit", "-qm", "old")
    second_old = git(second_source, "rev-parse", "HEAD")
    (second_source / "recipe.bb").write_text("new", encoding="utf-8")
    git(second_source, "commit", "-qam", "new")
    second_new = git(second_source, "rev-parse", "HEAD")
    git(
        root,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(second_source),
        "layers/second",
    )
    second_layer = root / "layers/second"
    git(second_layer, "checkout", "-q", "--detach", second_old)
    git(root, "add", ".gitmodules", "layers/second")
    git(root, "commit", "-qm", "add second layer")
    operations.resolver.bitbake_layers.show_layers.return_value = [
        LayerInfo(task.name, layer, 5),
        LayerInfo("second", second_layer, 5),
    ]
    config = WorkflowConfig(
        sbom_path=Path("sbom"),
        workspace_roots=[root],
        product_name="test",
        product_variant="test",
        product_layer=Path("product"),
        product_context=Path("context"),
        image_name="image",
        main_branch=git(root, "branch", "--show-current"),
    )
    manager = WorkspaceManager(
        GitClient(), config, LayerSetupSync(GitClient(), operations.resolver)
    )
    assert manager.recreate_staging_branch()
    manager.enable_layer_synchronization()
    manager.create_layer_patch_branch(task)

    git(
        layer,
        "checkout",
        "-q",
        "--detach",
        task.remediation_record.recommended_revision,
    )
    git(root, "add", "layers/meta")
    git(root, "commit", "-qm", "first pin")
    git(second_layer, "checkout", "-q", "--detach", second_new)
    git(root, "add", "layers/second")
    git(root, "commit", "-qm", "second pin")

    assert manager.collect_layer_on_staging(task)
    assert git(root, "log", "-2", "--format=%s").splitlines() == [
        "second pin",
        "first pin",
    ]
    assert (
        git(layer, "rev-parse", "HEAD") == task.remediation_record.recommended_revision
    )
    assert git(second_layer, "rev-parse", "HEAD") == second_new
    assert git(root, "status", "--porcelain") == ""

    manager.create_layer_patch_branch(LayerRemediationTask(name="next", packages=[]))
    assert git(layer, "rev-parse", "HEAD") == task.remediation_record.current_revision
    assert git(second_layer, "rev-parse", "HEAD") == second_old
    assert git(root, "status", "--porcelain") == ""


def test_sync_refuses_staged_gitlink_changes(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, operations, _ = revision_case
    target = task.remediation_record.recommended_revision
    git(layer, "checkout", "-q", "--detach", target)
    git(workspace.root, "add", "layers/meta")
    with pytest.raises(RuntimeError, match="unrelated changes"):
        LayerSetupSync(GitClient(), operations.resolver).synchronize_all(workspace)
    assert git(layer, "rev-parse", "HEAD") == target
    assert git(workspace.root, "diff", "--cached", "--name-only") == "layers/meta"


def test_sync_refuses_dirty_layer_before_moving_checkout(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionOperations, Mock
    ],
) -> None:
    workspace, layer, task, operations, _ = revision_case
    target = task.remediation_record.recommended_revision
    git(layer, "checkout", "-q", "--detach", target)
    (layer / "curl.bb").write_text("local edits", encoding="utf-8")
    with pytest.raises(RuntimeError, match="uncommitted changes"):
        LayerSetupSync(GitClient(), operations.resolver).synchronize_all(workspace)
    assert git(layer, "rev-parse", "HEAD") == target
    assert (layer / "curl.bb").read_text(encoding="utf-8") == "local edits"
