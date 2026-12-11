"""Tests for applying reviewed layer revisions."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.bitbake_recipes import BitbakeRecipes
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup_resolver import LayerSetupResolver
from bb_remediate.assessment.remediation_records import LayerRemediationRecord
from bb_remediate.patching.layer_revision_operations import LayerRevisionOperations
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.tasks import LayerPackageVersion, LayerRemediationTask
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
