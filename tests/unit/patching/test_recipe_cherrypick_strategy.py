"""Tests for applying reviewed recipe commits through downstream layers."""

import subprocess
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from bb_remediate import PATCH_BRANCH_PREFIX
from bb_remediate.adapters.bitbake.bitbake import Bitbake
from bb_remediate.adapters.bitbake.bitbake_layers import BitbakeLayers, LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.adapters.pullrequest_backend import PullRequest, PullRequestBackend
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    LayerSetupConfig,
    PatcherConfig,
    UpstreamLayerPatcherConfig,
)
from bb_remediate.patching.recipe_cherrypick_strategy import RecipeCherryPickStrategy
from bb_remediate.patching.revision_patcher import RevisionPatcher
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
    workspace, layer, base, target = revision_repositories
    workspace = replace(workspace, state_dir=workspace.root.parent / "state")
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
    git(workspace.root, "checkout", "-qb", task.feature_branch)
    git(workspace.root, "remote", "add", "origin", str(workspace.root))
    client = GitClient()
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo(task.name, layer, 5)]
    resolver = LayerSetupManager(client, layers, LayerSetupConfig())
    target_branch = "stable"
    git(workspace.root.parent / "source", "branch", target_branch, base)
    upstream_branch = git(workspace.root.parent / "source", "branch", "--show-current")
    config = PatcherConfig(
        upstream_layers={
            task.name: UpstreamLayerPatcherConfig(
                writable=True,
                downstream_branch=target_branch,
                upstream_branch=upstream_branch,
            )
        }
    )
    recipes = Mock(spec=Bitbake)
    recipes.get_recipe_source_and_version.return_value = (layer / "curl.bb", "1.0")
    recipes.verify_recipe_versions.return_value = (
        "curl: 2.0; version requirements passed",
    )
    recipes.build.return_value = True
    pr_backend = Mock(spec=PullRequestBackend)
    pr_backend.list_all.side_effect = lambda _repo, _branch: (
        {
            "layer-pr": (
                pr_backend.get_pull_request.return_value.source_branch,
                pr_backend.get_pull_request.return_value.state,
            )
        }
        if isinstance(pr_backend.get_pull_request.return_value, PullRequest)
        else {}
    )

    def create_pr(_repo: Path, branch: str, target: str, *_args: str) -> str:
        pr_backend.get_pull_request.return_value = PullRequest(
            "OPEN",
            branch,
            target,
            False,
            source_revision=git(layer, "rev-parse", "HEAD"),
        )
        return "layer-pr"

    pr_backend.create_pull_request.side_effect = create_pr
    return (
        workspace,
        layer,
        task,
        RecipeCherryPickStrategy(client, resolver, recipes, config, pr_backend),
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
    branch = git(layer, "branch", "--show-current")
    assert branch.startswith(PATCH_BRANCH_PREFIX)
    assert revision == git(workspace.root.parent / "source", "rev-parse", branch)
    strategy.pr_backend.create_pull_request.assert_called_once()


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


def test_recipe_commit_may_precede_the_tracked_upstream_tip(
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
    source = workspace.root.parent / "source"
    git(source, "commit", "--allow-empty", "-qm", "later upstream work")
    assert git(source, "rev-parse", "HEAD") != record.cherry_pick_commit

    evaluation = strategy.evaluate(task, workspace)

    assert evaluation.candidates
    assert evaluation.candidates[0].action.upstream_commit == record.cherry_pick_commit


def test_recipe_commit_must_belong_to_the_tracked_upstream_branch(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    source = workspace.root.parent / "source"
    layer_config = strategy.config.upstream_layers[task.name]
    git(source, "branch", "base-only", git(source, "rev-parse", "HEAD^"))
    strategy.config = replace(
        strategy.config,
        upstream_layers={task.name: replace(layer_config, upstream_branch="base-only")},
    )

    evaluation = strategy.evaluate(task, workspace)

    assert not evaluation.candidates
    assert "not on the tracked upstream branch" in evaluation.unavailable_reasons[0]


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


def test_review_waits_then_repins_to_merged_revision(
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
    proposed = git(layer, "rev-parse", "HEAD")
    branch = git(layer, "branch", "--show-current")
    source = workspace.root.parent / "source"
    target_branch = "stable"
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "OPEN", branch, target_branch, False, source_revision=proposed
    )
    review, ready = strategy.resume_downstream_pull_request(task, workspace)
    assert not ready
    assert review.proposed_revision == proposed
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == proposed
    )

    git(source, "checkout", "-q", target_branch)
    git(source, "cherry-pick", "-n", review.upstream_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    assert landed != proposed
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED", branch, target_branch, False, landed, proposed
    )
    review, ready = strategy.resume_downstream_pull_request(task, workspace)
    assert ready
    assert review.landed_revision == landed
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == landed
    )
    assert recipes.build.call_count == 3


def test_revision_patcher_continues_existing_proposal_before_planning(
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
    patcher = RevisionPatcher((strategy,), config=strategy.config)

    created = patcher.patch(task, workspace)
    assert created and not created.continued
    assert created.precondition is not None
    assert created.precondition.pull_request == "layer-pr"
    assert not created.precondition.ready
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None

    task.is_resumable = True
    pending = patcher.patch(task, workspace)
    assert pending and pending.continued
    assert pending.plan is None
    assert pending.precondition is not None and not pending.precondition.ready
    strategy.pr_backend.create_pull_request.assert_called_once()

    branch = review.layer_branch
    proposed = review.proposed_revision
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", "stable")
    assert record.cherry_pick_commit is not None
    git(source, "cherry-pick", "-n", record.cherry_pick_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED", branch, "stable", False, landed, proposed
    )

    merged = patcher.patch(task, workspace)
    assert merged and merged.continued
    assert merged.precondition is not None and merged.precondition.ready
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == landed
    )


def test_revision_patcher_refuses_missing_resumable_proposal(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    task.is_resumable = True

    result = RevisionPatcher((strategy,), config=strategy.config).patch(task, workspace)

    assert not result
    strategy.pr_backend.create_pull_request.assert_not_called()


def test_revision_patcher_does_not_restart_closed_proposal(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    patcher = RevisionPatcher((strategy,), config=strategy.config)
    assert patcher.patch(task, workspace)
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "CLOSED",
        review.layer_branch,
        review.target_branch,
        False,
        source_revision=review.proposed_revision,
    )
    task.is_resumable = True

    assert not patcher.patch(task, workspace)
    strategy.pr_backend.create_pull_request.assert_called_once()


def test_closed_downstream_pull_request_never_repins(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    proposed = git(layer, "rev-parse", "HEAD")
    branch = git(layer, "branch", "--show-current")
    target = "stable"
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "CLOSED", branch, target, False, source_revision=proposed
    )
    with pytest.raises(RuntimeError, match="closed without merging"):
        strategy.resume_downstream_pull_request(task, workspace)
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == proposed
    )


def test_downstream_pull_request_rejects_concurrent_product_pin_change(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    git(layer, "checkout", "-q", "--detach", review.base_revision)
    git(workspace.root, "add", "layers/meta")
    git(workspace.root, "commit", "-qm", "Change layer pin")
    task.is_resumable = True
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "OPEN",
        review.layer_branch,
        review.target_branch,
        False,
        source_revision=review.proposed_revision,
    )
    with pytest.raises(RuntimeError, match="pin changed"):
        strategy.resume_downstream_pull_request(task, workspace)


def test_failed_post_merge_build_does_not_change_product_pin(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _layer, task, strategy, recipes, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    git(source, "cherry-pick", "-n", review.upstream_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    recipes.build.return_value = False
    with pytest.raises(RuntimeError, match="BitBake build failed"):
        strategy.resume_downstream_pull_request(task, workspace)
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == review.proposed_revision
    )


def test_retry_recovers_published_branch_after_layer_pr_creation_fails(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _layer, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    strategy.pr_backend.create_pull_request.side_effect = [
        RuntimeError("hosting unavailable"),
        "layer-pr",
    ]
    outcome = strategy.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert git(workspace.root, "status", "--porcelain") == ""
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    assert not review.layer_pull_request
    assert git(workspace.root.parent / "source", "rev-parse", review.layer_branch) == (
        review.proposed_revision
    )
    strategy.pr_backend.list_all.side_effect = None
    strategy.pr_backend.list_all.return_value = {}

    def create_pr(_repo: Path, branch: str, target: str, *_args: str) -> str:
        strategy.pr_backend.get_pull_request.return_value = PullRequest(
            "OPEN", branch, target, False, source_revision=review.proposed_revision
        )
        return "layer-pr"

    strategy.pr_backend.create_pull_request.side_effect = create_pr
    resumed, ready = strategy.resume_downstream_pull_request(task, workspace)
    assert not ready
    assert resumed.layer_pull_request == "layer-pr"
    assert strategy.pr_backend.create_pull_request.call_count == 2
    assert (
        GitClient().submodule_revision(
            workspace.root, Path("layers/meta"), staged=False
        )
        == review.proposed_revision
    )


def test_downstream_branch_identity_is_stable_across_product_clones(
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
    clone = workspace.root.parent / "another-product"
    git(
        workspace.root.parent,
        "clone",
        "-q",
        "--no-checkout",
        str(workspace.root),
        str(clone),
    )
    other_workspace = replace(workspace, root=clone)

    original, _, _ = strategy._proposal_identity(task, workspace)
    copied, _, _ = strategy._proposal_identity(task, other_workspace)
    record.first_fixed_version = "2.1"
    changed, _, _ = strategy._proposal_identity(task, other_workspace)

    assert original.startswith(PATCH_BRANCH_PREFIX)
    assert copied == original
    assert changed != original


def test_restart_discovers_merged_pr_after_source_branch_deletion(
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
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    git(source, "cherry-pick", "-n", review.upstream_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    git(source, "branch", "-D", review.layer_branch)
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    restarted = RecipeCherryPickStrategy(
        GitClient(), strategy.resolver, recipes, strategy.config, strategy.pr_backend
    )
    task.is_resumable = True

    discovered, ready = restarted.resume_downstream_pull_request(task, workspace)

    assert ready
    assert discovered.landed_revision == landed
    assert git(layer, "rev-parse", "HEAD") == landed


@pytest.mark.parametrize("merge_style", ["squash", "rebase", "merge"])
def test_fresh_clone_resumes_after_source_branch_cleanup(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
    merge_style: str,
) -> None:
    workspace, layer, task, strategy, recipes, _ = cherry_pick_case
    git(layer, "config", "user.name", "Cherry Picker")
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    assert review.proposed_revision != review.upstream_commit
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    if merge_style == "squash":
        git(source, "cherry-pick", "-n", review.upstream_commit)
        git(source, "commit", "-qm", "landed")
    elif merge_style == "rebase":
        (source / "other.txt").write_text("unrelated", encoding="utf-8")
        git(source, "add", "other.txt")
        git(source, "commit", "-qm", "advance target")
        git(source, "cherry-pick", review.layer_branch)
    else:
        git(source, "merge", "-q", "--no-ff", review.layer_branch, "-m", "Merge")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    task.is_resumable = True
    assert strategy.resume_downstream_pull_request(task, workspace)[1]
    strategy.cleanup_downstream_pull_request(task, workspace)
    assert not strategy.git.remote_branch_exists(layer, review.layer_branch)
    clone = workspace.root.parent / "fresh-product"
    git(workspace.root.parent, "clone", "-q", str(workspace.root), str(clone))
    fresh_layer = clone / "layers/meta"
    git(clone, "clone", "-q", "--no-local", str(source), str(fresh_layer))
    git(fresh_layer, "checkout", "-q", "--detach", landed)
    missing = subprocess.run(
        ["git", "cat-file", "-e", review.proposed_revision],
        cwd=fresh_layer,
        capture_output=True,
        check=False,
    )
    assert (missing.returncode == 0) == (merge_style == "merge")
    layers = Mock(spec=BitbakeLayers)
    layers.show_layers.return_value = [LayerInfo(task.name, fresh_layer, 5)]
    resolver = LayerSetupManager(GitClient(), layers, LayerSetupConfig())
    recipes.get_recipe_source_and_version.return_value = (
        fresh_layer / "curl.bb",
        "2.0",
    )
    fresh = replace(workspace, root=clone, build_dir=clone)
    restarted = RecipeCherryPickStrategy(
        GitClient(), resolver, recipes, strategy.config, strategy.pr_backend
    )

    discovered, ready = restarted.resume_downstream_pull_request(task, fresh)
    assert ready
    assert discovered.landed_revision == landed


def test_cleanup_waits_for_landed_product_pin_and_deletes_remote_branch(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    git(layer, "config", "user.name", "Cherry Picker")
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    git(source, "cherry-pick", "-n", review.upstream_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )

    with pytest.raises(RuntimeError, match="product pin"):
        strategy.cleanup_downstream_pull_request(task, workspace)
    assert strategy.git.remote_branch_exists(layer, review.layer_branch)
    task.is_resumable = True
    assert strategy.resume_downstream_pull_request(task, workspace)[1]
    strategy.cleanup_downstream_pull_request(task, workspace)
    assert not strategy.git.remote_branch_exists(layer, review.layer_branch)
    strategy.cleanup_downstream_pull_request(task, workspace)


def test_cleanup_refuses_concurrent_downstream_branch_change(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace, _layer, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    git(source, "merge", "-q", "--no-ff", review.layer_branch, "-m", "Merge")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    task.is_resumable = True
    assert strategy.resume_downstream_pull_request(task, workspace)[1]
    delete = strategy.git.delete_remote_branch

    def race(repo: Path, branch: str, expected_head: str) -> bool:
        git(source, "branch", "-f", branch, landed)
        return delete(repo, branch, expected_head)

    monkeypatch.setattr(strategy.git, "delete_remote_branch", race)
    with pytest.raises(RuntimeError, match="delete unchanged"):
        strategy.cleanup_downstream_pull_request(task, workspace)
    assert git(source, "rev-parse", review.layer_branch) == landed


def test_cleanup_retains_branch_when_landed_patch_cannot_prove_recovery(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    git(layer, "config", "user.name", "Cherry Picker")
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    git(source, "checkout", "-q", review.target_branch)
    (source / "curl.bb").write_text("different", encoding="utf-8")
    git(source, "commit", "-qam", "different landed patch")
    landed = git(source, "rev-parse", "HEAD")
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    task.is_resumable = True
    assert strategy.resume_downstream_pull_request(task, workspace)[1]

    with pytest.raises(RuntimeError, match="Cannot safely recover"):
        strategy.cleanup_downstream_pull_request(task, workspace)
    assert strategy.git.remote_branch_exists(layer, review.layer_branch)


def test_cleanup_retains_branch_when_upstream_commit_would_be_unavailable(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    git(layer, "config", "user.name", "Cherry Picker")
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    source = workspace.root.parent / "source"
    old_branch = git(source, "branch", "--show-current")
    git(source, "checkout", "-q", review.target_branch)
    git(source, "cherry-pick", "-n", review.upstream_commit)
    git(source, "commit", "-qm", "landed")
    landed = git(source, "rev-parse", "HEAD")
    git(source, "branch", "-D", old_branch)
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        landed,
        review.proposed_revision,
    )
    task.is_resumable = True
    assert strategy.resume_downstream_pull_request(task, workspace)[1]

    with pytest.raises(RuntimeError, match="upstream commit would be unavailable"):
        strategy.cleanup_downstream_pull_request(task, workspace)
    assert strategy.git.remote_branch_exists(layer, review.layer_branch)


def test_ambiguous_downstream_pr_history_requires_manual_resolution(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    strategy.pr_backend.list_all.side_effect = None
    strategy.pr_backend.list_all.return_value = {
        "first": (review.layer_branch, "OPEN"),
        "second": (review.layer_branch, "CLOSED"),
    }

    with pytest.raises(RuntimeError, match="Ambiguous"):
        strategy.resume_downstream_pull_request(task, workspace)


def test_missing_deleted_proposal_commit_requires_manual_resolution(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    candidate = strategy.evaluate(task, workspace).candidates[0]
    assert strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    git(workspace.root.parent / "source", "branch", "-D", review.layer_branch)
    strategy.pr_backend.get_pull_request.return_value = PullRequest(
        "MERGED",
        review.layer_branch,
        review.target_branch,
        False,
        review.base_revision,
        "f" * 40,
    )

    with pytest.raises(RuntimeError):
        strategy.resume_downstream_pull_request(task, workspace)


def test_failed_retry_build_restores_checkout_before_pr_creation(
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
    strategy.pr_backend.create_pull_request.side_effect = RuntimeError("unavailable")
    assert not strategy.execute(candidate, task, workspace).succeeded
    review = strategy.load_downstream_pull_request(task, workspace)
    assert review is not None
    recipes.build.return_value = False

    with pytest.raises(RuntimeError, match="BitBake build failed"):
        strategy.resume_downstream_pull_request(task, workspace)

    assert git(layer, "rev-parse", "HEAD") == review.base_revision
    assert git(workspace.root, "status", "--porcelain") == ""
    assert strategy.pr_backend.create_pull_request.call_count == 1


def test_multiple_revision_actions_fail_before_publishing(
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
    other = replace(record, recipe="other", vulnerability_id="CVE-2")
    task.package_tasks.append(
        PackageRemediationTask("other", task.name, "1.0", {"CVE-2": other})
    )
    candidate = next(
        item
        for item in strategy.evaluate(task, workspace).candidates
        if ("curl", "CVE-1") in item.covered_requirements
    )
    outcome = strategy.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert outcome.requires_manual_resolution
    strategy.pr_backend.create_pull_request.assert_not_called()
    assert "refs/heads/bb-remediate/" not in git(
        workspace.root.parent / "source", "show-ref"
    )


def test_changed_pr_head_prevents_product_pin(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, layer, task, strategy, _, _ = cherry_pick_case
    before = git(workspace.root, "rev-parse", "HEAD")
    candidate = strategy.evaluate(task, workspace).candidates[0]

    def create_pr(_repo: Path, branch: str, target: str, *_args: str) -> str:
        strategy.pr_backend.get_pull_request.return_value = PullRequest(
            "OPEN", branch, target, False, source_revision="f" * 40
        )
        return "layer-pr"

    strategy.pr_backend.create_pull_request.side_effect = create_pr
    outcome = strategy.execute(candidate, task, workspace)
    assert not outcome.succeeded
    assert "does not match" in outcome.reason
    assert git(workspace.root, "rev-parse", "HEAD") == before
    assert git(layer, "rev-parse", "HEAD") == git(
        workspace.root, "rev-parse", "HEAD:layers/meta"
    )


def test_missing_downstream_target_requires_configuration_not_reassessment(
    cherry_pick_case: tuple[
        Workspace,
        Path,
        LayerRemediationTask,
        RecipeCherryPickStrategy,
        Mock,
        RemediationRecord,
    ],
) -> None:
    workspace, _, task, strategy, _, _ = cherry_pick_case
    config = replace(
        strategy.config,
        upstream_layers={task.name: UpstreamLayerPatcherConfig(writable=True)},
    )
    strategy.config = config
    result = RevisionPatcher((strategy,), config=config).patch(task, workspace)
    assert not result
    assert not result.changes
    assert "review target branch" in result.unavailable_reasons[strategy.name][0]
    strategy.pr_backend.create_pull_request.assert_not_called()
