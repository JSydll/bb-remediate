"""Tests for applying reviewed layer revisions."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate.adapters.bitbake import Bitbake
from bb_remediate.adapters.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.resolver import LayerSetupResolver
from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.patcher_config import LayerSetupConfig
from bb_remediate.patching.revision_strategy import LayerRevisionUpdateStrategy
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workspace import Workspace


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def revision_case(
    tmp_path: Path,
) -> tuple[Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock]:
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
        package_tasks=[
            PackageRemediationTask(
                name="curl",
                layer="meta-example",
                current_version="1.0",
                records={
                    "CVE-1": RemediationRecord(
                        vulnerability_id="CVE-1",
                        recipe="curl",
                        layer="meta-example",
                        current_version="1.0",
                        first_fixed_version="2.0",
                        summary="Finding",
                        affected_sources=[],
                        recommendation_rationale="Reviewed",
                        threat_model_context="",
                        strategy="layer_revision_update",
                        severity="HIGH",
                        assessment_status="affected",
                    )
                },
            )
        ],
        remediation_record=record,
    )
    client = GitClient()
    bitbake_layers = Mock(spec=BitbakeLayers)
    bitbake_layers.show_layers.return_value = [LayerInfo(task.name, layer, 5)]
    resolver = LayerSetupResolver(client, bitbake_layers, LayerSetupConfig())
    recipes = Mock(spec=Bitbake)
    recipes.verify_recipe_versions.return_value = (
        "curl: 2.0; version requirements passed",
    )
    recipes.build.return_value = True
    return (
        workspace,
        layer,
        task,
        LayerRevisionUpdateStrategy(client, resolver, recipes),
        recipes,
    )


def test_reviewed_layer_revision_is_validated_and_committed(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, layer, task, strategy, recipes = revision_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    outcome = strategy.execute(candidate, task, workspace)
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
    recipes.verify_recipe_versions.assert_called_once_with(
        workspace, layer, {"curl": ["2.0"]}
    )
    recipes.build.assert_called_once_with(workspace, "curl")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("assessment_status", "not_affected"),
        ("strategy", "package_upgrade"),
        ("first_fixed_version", ""),
    ],
)
def test_unapproved_or_inapplicable_requirements_are_not_covered(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
    field: str,
    value: str,
) -> None:
    workspace, _, task, operations, _ = revision_case
    setattr(task.package_tasks[0].records["CVE-1"], field, value)
    result = operations.evaluate(task, workspace)
    assert not result.candidates
    assert "no approved requirements" in result.unavailable_reasons[0]


def test_failed_checkout_does_not_validate_or_commit_pin(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, _, task, operations, recipes = revision_case
    candidate = operations.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    monkeypatch.setattr(operations.git, "checkout_detached", Mock(return_value=False))

    outcome = operations.execute(candidate, task, workspace)

    assert not outcome.succeeded
    assert "Unable to check out" in outcome.reason
    recipes.verify_recipe_versions.assert_not_called()
    recipes.build.assert_not_called()
    assert git(workspace.root, "rev-parse", "HEAD") == before


def test_failed_recipe_validation_does_not_commit_pin(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, _, task, operations, recipes = revision_case
    candidate = operations.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    recipes.verify_recipe_versions.side_effect = RuntimeError(
        "recipe version is too old"
    )
    outcome = operations.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert "too old" in outcome.reason
    recipes.build.assert_not_called()
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert git(workspace.root, "diff", "--cached", "--name-only") == ""


def test_failed_recipe_build_does_not_commit_pin(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, _, task, operations, recipes = revision_case
    candidate = operations.evaluate(task, workspace).candidates[0]
    before = git(workspace.root, "rev-parse", "HEAD")
    recipes.build.return_value = False

    outcome = operations.execute(candidate, task, workspace)

    assert not outcome.succeeded
    assert "BitBake build failed for curl" in outcome.reason
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert git(workspace.root, "diff", "--cached", "--name-only") == ""


def test_unadvertised_reviewed_revision_is_unavailable(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, _, task, operations, _ = revision_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    evaluation = operations.evaluate(task, workspace)
    assert not evaluation.candidates
    assert "not an advertised" in evaluation.unavailable_reasons[0]


def test_remote_branch_listing_option_includes_tag_object_and_peeled_ids(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, layer, _, strategy, _ = revision_case
    source = workspace.root.parent / "source"
    git(source, "tag", "release-light")
    git(source, "tag", "-a", "release-annotated", "-m", "Reviewed")
    branch = git(source, "branch", "--show-current")
    commit = git(source, "rev-parse", "HEAD")

    assert strategy.git.list_remote_branches(layer, "") == [branch]
    refs = strategy.git.list_remote_branches(layer, "", include_tags_and_oids=True)
    assert refs[f"refs/heads/{branch}"] == commit
    assert refs["refs/tags/release-light"] == commit
    assert refs["refs/tags/release-annotated"] == git(
        source, "rev-parse", "refs/tags/release-annotated"
    )
    assert refs["refs/tags/release-annotated^{}"] == commit
    assert strategy.git.list_remote_branches(layer, "release-") == []
    assert set(
        strategy.git.list_remote_branches(layer, "release-", include_tags_and_oids=True)
    ) == {
        "refs/tags/release-light",
        "refs/tags/release-annotated",
        "refs/tags/release-annotated^{}",
    }


def test_reviewed_annotated_tag_is_fetched_without_updating_local_refs(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, layer, task, strategy, _ = revision_case
    source = workspace.root.parent / "source"
    (source / "curl.bb").write_text("tagged fix", encoding="utf-8")
    git(source, "commit", "-qam", "tagged fix")
    assert task.remediation_record is not None
    task.remediation_record.recommended_revision = git(source, "rev-parse", "HEAD")
    git(source, "tag", "-a", "reviewed", "-m", "Reviewed")
    (source / "curl.bb").write_text("newer", encoding="utf-8")
    git(source, "commit", "-qam", "newer")
    refs_before = git(layer, "for-each-ref", "--format=%(refname) %(objectname)")
    fetch_head = Path(git(layer, "rev-parse", "--git-path", "FETCH_HEAD"))
    if not fetch_head.is_absolute():
        fetch_head = layer / fetch_head
    fetch_head_before = fetch_head.read_bytes() if fetch_head.exists() else None

    candidate = strategy.evaluate(task, workspace).candidates[0]
    outcome = strategy.execute(candidate, task, workspace)

    assert outcome.succeeded
    assert (
        git(layer, "for-each-ref", "--format=%(refname) %(objectname)") == refs_before
    )
    assert (
        fetch_head.read_bytes() if fetch_head.exists() else None
    ) == fetch_head_before


def test_layer_revision_rejects_mismatched_fetch_url(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, layer, task, strategy, _ = revision_case
    git(layer, "remote", "set-url", "origin", str(workspace.root / "other"))

    evaluation = strategy.evaluate(task, workspace)

    assert not evaluation.candidates
    assert "origin does not match" in evaluation.unavailable_reasons[0]


def test_layer_revision_fetch_accepts_distinct_push_url(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    workspace, layer, task, strategy, _ = revision_case
    git(layer, "remote", "set-url", "--push", "origin", str(workspace.root / "other"))

    candidate = strategy.evaluate(task, workspace).candidates[0]

    assert strategy.execute(candidate, task, workspace).succeeded


def test_invalid_or_unfetchable_remote_ref_is_rejected(
    revision_case: tuple[
        Workspace, Path, LayerRemediationTask, LayerRevisionUpdateStrategy, Mock
    ],
) -> None:
    _, layer, _, strategy, _ = revision_case

    assert not strategy.git.fetch_ref(layer, "--upload-pack=bad", update_tracking=False)
    assert not strategy.git.fetch_ref(
        layer, "refs/heads/missing", update_tracking=False
    )
