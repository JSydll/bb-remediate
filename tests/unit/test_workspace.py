"""Tests for workspaces and Git operations."""

import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.pullrequest_backend import PullRequestBackend
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.remediation_records import LayerRemediationRecord, RemediationRecord
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import PatchScheduler
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.patching.revision_strategy import (
    FirstFixedVersionRevision, PackageUpgradeAction, RevisionCandidate,
    StrategyEvaluation, StrategyOutcome,
)
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import LayerPackageVersion, LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace
from bb_remediate.workspace_manager import WorkspaceManager


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    run_git(workspace, "init", "--initial-branch=main")
    run_git(workspace, "config", "user.name", "Test User")
    run_git(workspace, "config", "user.email", "test@example.com")
    (workspace / "tracked.txt").write_text("base\n", encoding="utf-8")
    run_git(workspace, "add", "tracked.txt")
    run_git(workspace, "commit", "-m", "initial")
    return workspace


def run_git(workspace: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=workspace,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def make_config(*workspace_roots: Path) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=list(workspace_roots),
        product_layer=Path("meta-product"),
        sbom_path=Path("sbom.spdx.json"),
        product_context=Path("context.json"),
        product_name="test-product",
        product_variant="test-variant",
    )


def make_package_task(recipe: str = "package-a") -> PackageRemediationTask:
    return PackageRemediationTask(
        name=recipe,
        layer="meta-product",
        current_version="1.0",
        records={},
    )


def test_git_client_branch_operations_and_clean_state(repository: Path) -> None:
    git = GitClient()

    assert git.current_branch(repository) == "main"
    assert git.head_commit(repository) == run_git(repository, "rev-parse", "HEAD")
    assert git.is_clean(repository)
    assert git.create_branch(repository, "feature/test", "main")
    assert git.current_branch(repository) == "feature/test"
    assert git.list_branches(repository, "feature/") == ["feature/test"]

    (repository / "untracked.txt").write_text("dirty\n", encoding="utf-8")
    assert not git.is_clean(repository)
    assert not git.checkout_branch(repository, "main")
    assert git.current_branch(repository) == "feature/test"


def test_dirty_patch_work_is_preserved_in_isolated_review_worktree(
    repository: Path, tmp_path: Path
) -> None:
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    (repository / "tracked.txt").write_text("partial patch\n")
    (repository / "untracked.txt").write_text("unrelated\n")

    with manager.review_workspace(repository) as review:
        assert review != repository
        assert (review / "tracked.txt").read_text() == "base\n"
        assert not (review / "untracked.txt").exists()
        assert manager.git.create_branch(review, "review", "main")
    assert not review.exists()
    assert (repository / "tracked.txt").read_text() == "partial patch\n"
    assert (repository / "untracked.txt").read_text() == "unrelated\n"
    assert manager.git.current_branch(repository) == "main"


def test_dirty_review_worktree_is_retained_on_failure(repository: Path, tmp_path: Path) -> None:
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    (repository / "tracked.txt").write_text("partial patch\n")
    with manager.review_workspace(repository) as review:
        (review / "tracked.txt").write_text("review work\n")
    assert (review / "tracked.txt").read_text() == "review work\n"
    assert (repository / "tracked.txt").read_text() == "partial patch\n"


def test_reassessment_branch_fails_closed_when_fetch_fails(repository: Path) -> None:
    manager = WorkspaceManager(GitClient(), make_config(repository))
    with pytest.raises(RuntimeError, match="fetch main"):
        manager.create_reassessment_branch(make_package_task(), repository)
    assert manager.git.current_branch(repository) == "main"


@pytest.mark.parametrize("location", ["local", "remote"])
def test_existing_reassessment_branch_is_not_replaced(
    repository: Path, tmp_path: Path, location: str
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    manager = WorkspaceManager(GitClient(), make_config(repository))
    task = make_package_task()
    branch = manager._task_branch("bb-remediate/assessment/strategy/", task.name)
    run_git(repository, "branch", branch)
    if location == "remote":
        run_git(repository, "push", "origin", branch)
        run_git(repository, "branch", "-D", branch)
    original = run_git(repository, "rev-parse", "HEAD")
    with pytest.raises(RuntimeError, match="manual resolution"):
        manager.create_reassessment_branch(task, repository)
    assert manager.git.current_branch(repository) == "main"
    assert run_git(repository, "rev-parse", (
        branch if location == "local" else f"origin/{branch}"
    )) == original


def test_new_review_push_does_not_replace_concurrent_remote_branch(
    repository: Path, tmp_path: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    git = GitClient()
    assert git.create_branch(repository, "review", "main")
    (repository / "tracked.txt").write_text("our review\n")
    run_git(repository, "commit", "-am", "our review")
    run_git(repository, "push", "origin", "main:refs/heads/review")
    assert not git.push_new_branch(repository, "review")
    assert run_git(repository, "ls-remote", "origin", "refs/heads/review").split()[0] == (
        run_git(repository, "rev-parse", "main")
    )


def test_review_worktree_retains_ignored_files(repository: Path, tmp_path: Path) -> None:
    (repository / ".gitignore").write_text("ignored.txt\n")
    run_git(repository, "add", ".gitignore")
    run_git(repository, "commit", "-m", "ignore local artifacts")
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    with manager.review_workspace(repository) as review:
        (review / "ignored.txt").write_text("keep this\n")
    assert (review / "ignored.txt").read_text() == "keep this\n"
    assert manager.git.is_clean(repository)


def test_partial_review_write_failure_is_isolated_and_retained(
    repository: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    engine = AssessmentEngine(None, config)
    records = {
        finding: RemediationRecord(
            finding, "curl", "meta-product", "1.0", "1.1", "summary", [],
            "reason", "context", "package_upgrade", "HIGH",
        )
        for finding in ("CVE-1", "CVE-2")
    }
    task = PackageRemediationTask("curl", "meta-product", "1.0", records)
    paths = engine.persist_package_records(task, repository)
    assert paths
    run_git(repository, "add", "remediation-records")
    run_git(repository, "commit", "-m", "approved records")
    originals = [(repository / path).read_text() for path in paths]
    for finding, record in records.items():
        task.fixed_version_review_originals[finding] = "1.1"
        record.first_fixed_version = "1.2"

    original_write = Path.write_text

    def fail_second(path, *args, **kwargs):
        if path.name == paths[1].name and "review-worktrees" in path.parts:
            raise OSError("simulated write failure")
        return original_write(path, *args, **kwargs)

    with manager.review_workspace(repository) as review:
        monkeypatch.setattr(Path, "write_text", fail_second)
        assert engine.persist_reassessment_records(task, review) is None

    assert [(repository / path).read_text() for path in paths] == originals
    assert yaml.safe_load((review / paths[0]).read_text())["first_fixed_version"] == "1.2"
    assert (review / paths[1]).read_text() == originals[1]
    assert manager.git.current_branch(repository) == "main"


@pytest.mark.parametrize("pr_succeeds", [True, False])
def test_dirty_execution_publishes_reassessment_without_patch_changes(
    repository: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture, pr_succeeds: bool
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    engine = AssessmentEngine(None, config)
    record = RemediationRecord(
        vulnerability_id="CVE-1", recipe="curl", layer="meta-product",
        current_version="1.0", first_fixed_version="1.1", summary="finding",
        affected_sources=[], recommendation_rationale="reason",
        threat_model_context="context", strategy="package_upgrade",
        severity="HIGH", assessment_status="affected",
    )
    package = PackageRemediationTask("curl", "meta-product", "1.0", {"CVE-1": record})
    assert engine.persist_package_records(package, repository)
    run_git(repository, "add", "remediation-records")
    run_git(repository, "commit", "-m", "approved record")
    run_git(repository, "push", "-u", "origin", "main")
    other = tmp_path / "other"
    run_git(tmp_path, "clone", str(remote), str(other))
    run_git(other, "config", "user.name", "Test User")
    run_git(other, "config", "user.email", "test@example.com")
    upstream_record = other / record.source_path
    upstream_payload = yaml.safe_load(upstream_record.read_text())
    upstream_payload["summary"] = "new upstream assessment"
    upstream_record.write_text(yaml.safe_dump(upstream_payload))
    run_git(other, "commit", "-am", "update unrelated assessment")
    run_git(other, "push")
    layer = LayerRemediationTask(
        name="meta-product",
        packages=[LayerPackageVersion("curl", "1.0", {"CVE-1": "1.1"}, {"CVE-1": "package_upgrade"})],
        remediation_record=LayerRemediationRecord("meta-product", "old", "new", "reason", "none", ["CVE-1"]),
        package_tasks=[package],
    )
    candidate = RevisionCandidate(
        "package_upgrade", PackageUpgradeAction("curl", "1.5"),
        frozenset({("curl", "CVE-1")}), 1, (),
    )

    class Strategy:
        name = "package_upgrade"

        def evaluate(self, task, workspace):
            return StrategyEvaluation((candidate,))

        def execute(self, candidate, task, workspace):
            (workspace.root / "tracked.txt").write_text("partial patch\n")
            (workspace.root / "untracked.txt").write_text("unrelated\n")
            return StrategyOutcome(True, fixed_version_revisions=(
                FirstFixedVersionRevision("curl", "CVE-1", "1.2"),
            ))

    patcher = RevisionPatcher((Strategy(),))
    patch_engine = Mock(spec=PatchEngine)
    patch_engine.patch_layer.side_effect = patcher.patch
    backend = Mock(spec=PullRequestBackend)
    backend.create_pull_request.return_value = pr_succeeds
    remediator = Remediator(config, manager, engine, patch_engine, Mock(), backend, Mock(), Mock())
    workspace = manager.get_workspace(layer)
    layer.feature_branch = manager.create_layer_patch_branch(layer, workspace)

    assert not remediator._patch_one(layer, workspace)
    assert (repository / "tracked.txt").read_text() == "partial patch\n"
    assert (repository / "untracked.txt").read_text() == "unrelated\n"
    assert manager.git.current_branch(repository) == layer.feature_branch
    assert list((config.state_dir / "review-worktrees").iterdir()) == []
    args = backend.create_pull_request.call_args.args
    assert "Updated assessment proposal" in args[3]
    assert "First fixed version" in args[4]
    assert "infeasible" not in args[4]
    branch = args[1]
    remote_record = run_git(repository, "show", f"origin/{branch}:{record.source_path}")
    updated = yaml.safe_load(remote_record)
    assert updated["first_fixed_version"] == "1.2"
    assert updated["summary"] == "new upstream assessment"
    assert run_git(repository, "show", f"origin/{branch}:tracked.txt") == "base"
    assert not manager.git.remote_branch_exists(repository, layer.feature_branch)
    if not pr_succeeds:
        assert "Unable to open assessment pull request" in caplog.text
        assert "Unable to publish reassessment" in caplog.text


def test_workspace_commands_report_timeouts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = Workspace(
        root=tmp_path,
        build_dir=tmp_path,
        state_dir=tmp_path / "state",
        env={},
    )

    def timeout(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(["long-running"], 1)

    monkeypatch.setattr("bb_remediate.workspace.subprocess.run", timeout)

    with pytest.raises(RuntimeError, match="timed out"):
        workspace.run(["long-running"], timeout=1)


def test_git_client_cherry_pick_and_recreate_branch(repository: Path) -> None:
    git = GitClient()
    assert git.create_branch(repository, "feature/fix", "main")
    (repository / "tracked.txt").write_text("fixed\n", encoding="utf-8")
    run_git(repository, "commit", "-am", "apply fix")
    assert git.checkout_branch(repository, "main")
    assert git.cherry_pick(repository, "feature/fix")
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "fixed\n"

    assert git.create_branch(repository, "staging", "main")
    (repository / "tracked.txt").write_text("staging-only\n", encoding="utf-8")
    run_git(repository, "commit", "-am", "temporary staging change")
    assert git.checkout_branch(repository, "main")
    assert git.synchronize_branch(repository, "staging", "main")
    assert git.current_branch(repository) == "staging"
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "fixed\n"


def test_git_client_rebases_pending_branch_onto_remote_main(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")
    client = GitClient()
    branch = "bb-remediate/patch/package-a"
    assert client.create_branch(repository, branch, "main")
    (repository / "patch.txt").write_text("patch\n", encoding="utf-8")
    run_git(repository, "add", "patch.txt")
    run_git(repository, "commit", "-m", "patch")
    assert client.push_branch(repository, branch)
    assert client.checkout_branch(repository, "main")
    (repository / "tracked.txt").write_text("updated main\n", encoding="utf-8")
    run_git(repository, "commit", "-am", "update main")
    assert client.push_branch(repository, "main")

    assert client.checkout_branch(repository, branch)
    assert client.fetch_branch(repository, "main")
    assert client.rebase_branch(repository, "origin/main")
    assert client.push_branch(repository, branch, force_with_lease=True)
    assert run_git(
        repository, "merge-base", "--is-ancestor", "origin/main", branch
    ) == ""
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "updated main\n"
    assert (repository / "patch.txt").read_text(encoding="utf-8") == "patch\n"


def test_git_client_treats_timed_out_commands_as_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def timeout(*_args: object, **_kwargs: object) -> None:
        raise subprocess.TimeoutExpired(["git", "status"], 1)

    monkeypatch.setattr("bb_remediate.adapters.git_client.subprocess.run", timeout)

    with pytest.raises(RuntimeError, match="timed out"):
        GitClient(timeout_seconds=1).is_clean(tmp_path)


def test_git_client_aborts_conflicting_rebase(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")
    client = GitClient()
    branch = "bb-remediate/patch/package-a"
    assert client.create_branch(repository, branch, "main")
    (repository / "tracked.txt").write_text("patch version\n", encoding="utf-8")
    run_git(repository, "commit", "-am", "patch version")
    assert client.push_branch(repository, branch)
    assert client.checkout_branch(repository, "main")
    (repository / "tracked.txt").write_text("main version\n", encoding="utf-8")
    run_git(repository, "commit", "-am", "main version")
    assert client.push_branch(repository, "main")
    assert client.fetch_branch(repository, "main")
    assert client.checkout_branch(repository, branch)

    assert not client.rebase_branch(repository, "origin/main")
    assert client.is_clean(repository)
    assert client.current_branch(repository) == branch


@pytest.mark.parametrize("published", [False, True])
def test_patch_branch_uses_remote_state_as_authority(
    tmp_path: Path, repository: Path, published: bool
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")
    task = make_package_task()
    branch = f"bb-remediate/patch/{task.name}"
    git = GitClient()
    assert git.create_branch(repository, branch, "main")
    (repository / "remote-change.txt").write_text("published\n", encoding="utf-8")
    run_git(repository, "add", "remote-change.txt")
    run_git(repository, "commit", "-m", "published change")
    if published:
        assert git.push_branch(repository, branch)
    (repository / "local-only.txt").write_text("unpublished\n", encoding="utf-8")
    run_git(repository, "add", "local-only.txt")
    run_git(repository, "commit", "-m", "local-only change")
    assert git.checkout_branch(repository, "main")

    manager = WorkspaceManager(git, make_config(repository))
    assert manager.create_patch_branch(task, repository) == branch

    assert task.resume_existing_branch is published
    assert not (repository / "local-only.txt").exists()
    assert (repository / "remote-change.txt").exists() is published


def test_layer_patch_branch_resumes_and_rebases_remote(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    task = LayerRemediationTask(name="meta-product", packages=[])
    branch = "bb-remediate/patch/layer/meta-product"
    run_git(repository, "checkout", "-b", branch)
    (repository / "layer.txt").write_text("layer patch\n")
    run_git(repository, "add", "layer.txt")
    run_git(repository, "commit", "-m", "layer patch")
    run_git(repository, "push", "-u", "origin", branch)
    run_git(repository, "checkout", "main")
    (repository / "upstream.txt").write_text("upstream\n")
    run_git(repository, "add", "upstream.txt")
    run_git(repository, "commit", "-m", "advance main")
    run_git(repository, "push", "origin", "main")
    manager = WorkspaceManager(GitClient(), make_config(repository))
    patch_engine = Mock(spec=PatchEngine)
    remediator = Remediator(
        manager.config, manager, Mock(spec=AssessmentEngine), patch_engine,
        Mock(), Mock(spec=PullRequestBackend), Mock(), Mock(),
    )
    workspace = manager.get_workspace(task)

    assert remediator._prepare_patch_task(task, workspace)
    assert task.resume_existing_branch
    assert remediator._patch_one(task, workspace)
    patch_engine.patch_layer.assert_not_called()
    assert run_git(repository, "merge-base", "--is-ancestor", "origin/main", branch) == ""
    assert run_git(repository, "rev-parse", branch) == run_git(
        repository, "rev-parse", f"origin/{branch}"
    )
    assert (repository / "layer.txt").read_text() == "layer patch\n"
    assert (repository / "upstream.txt").read_text() == "upstream\n"


def test_rebase_lease_rejects_concurrent_remote_update_even_after_fetch(
    tmp_path: Path, repository: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    manager = WorkspaceManager(GitClient(), make_config(repository))
    task = make_package_task()
    task.feature_branch = manager.create_patch_branch(task, repository)
    (repository / "patch.txt").write_text("patch\n")
    assert manager.publish_branch(task, repository)
    other = tmp_path / "other"
    run_git(tmp_path, "clone", "--branch", task.feature_branch, str(remote), str(other))
    run_git(other, "config", "user.name", "Test User")
    run_git(other, "config", "user.email", "test@example.com")
    original_rebase = manager.git.rebase_branch

    def concurrent_update(workspace: Path, upstream: str) -> bool:
        (other / "concurrent.txt").write_text("concurrent\n")
        run_git(other, "add", "concurrent.txt")
        run_git(other, "commit", "-m", "concurrent")
        run_git(other, "push")
        assert manager.git.fetch_branch(workspace, task.feature_branch)
        return original_rebase(workspace, upstream)

    monkeypatch.setattr(manager.git, "rebase_branch", concurrent_update)
    assert not manager.rebase_patch_branch(task, repository)
    assert run_git(other, "rev-parse", "HEAD") == run_git(
        repository, "ls-remote", "origin", f"refs/heads/{task.feature_branch}"
    ).split()[0]


def test_git_client_commits_only_selected_paths(repository: Path) -> None:
    git = GitClient()
    record_path = Path("remediation-records/CVE-2025-1234.yaml")
    target = repository / record_path
    target.parent.mkdir()
    target.write_text("vulnerability_id: CVE-2025-1234\n", encoding="utf-8")

    assert git.commit_paths(repository, [record_path], "Add assessment record")
    assert git.is_clean(repository)
    assert run_git(repository, "log", "-1", "--format=%s") == ("Add assessment record")


def test_git_client_reads_remediation_records_from_a_branch(repository: Path) -> None:
    git = GitClient()
    record_path = Path("remediation-records/CVE-2025-1234.yaml")
    record = repository / record_path
    record.parent.mkdir()
    record.write_text("vulnerability_id: CVE-2025-1234\n", encoding="utf-8")
    assert git.commit_paths(repository, [record_path], "Add assessment record")

    assert git.list_files_at_ref(repository, "main", Path("remediation-records")) == [
        record_path
    ]
    assert git.read_file_at_ref(repository, "main", record_path) == (
        "vulnerability_id: CVE-2025-1234\n"
    )


def test_workspace_manager_assigns_and_creates_feature_branch(
    tmp_path: Path,
) -> None:
    first = tmp_path / "integration"
    second = tmp_path / "worker"
    git = Mock()
    git.list_branches.return_value = []
    git.create_branch.return_value = True
    manager = WorkspaceManager(git, make_config(first, second))
    task = make_package_task()

    assert manager.integration_workspace == first
    workspace = manager.get_workspace(task)
    assert workspace.root == second.resolve()
    assert manager.create_assessment_branch(task) == (
        "bb-remediate/assessment/package-a"
    )
    git.create_branch.assert_called_once_with(
        second.resolve(),
        "bb-remediate/assessment/package-a",
        "main",
    )


def test_workspace_manager_collects_task_into_staging(tmp_path: Path) -> None:
    integration = tmp_path / "integration"
    worker = tmp_path / "worker"
    git = Mock()
    git.is_clean.return_value = True
    git.checkout_branch.return_value = True
    git.is_merged.side_effect = [False, True]
    git.list_branches.return_value = ["bb-remediate/patch/package-a"]
    git.head_commit_at_ref.return_value = "feature-head"
    git.head_commit.return_value = "staging-head"
    git.merge_branch.return_value = True
    manager = WorkspaceManager(git, make_config(integration, worker))

    assert manager.collect_on_staging(make_package_task(), feature_head="feature-head")
    git.checkout_branch.assert_called_once_with(integration, "bb-remediate/staging")
    git.fetch_branch.assert_called_once_with(
        integration,
        "bb-remediate/patch/package-a",
    )
    git.head_commit_at_ref.assert_called_once_with(
        integration,
        "origin/bb-remediate/patch/package-a",
    )
    git.merge_branch.assert_called_once_with(integration, "feature-head")


def test_workspace_manager_maps_layer_patch_branch_to_task_workspace(
    tmp_path: Path,
) -> None:
    integration = tmp_path / "integration"
    worker = tmp_path / "worker"
    git = Mock()
    git.list_branches.return_value = []
    git.remote_branch_exists.return_value = False
    git.create_branch.return_value = True
    manager = WorkspaceManager(git, make_config(integration, worker))
    task = LayerRemediationTask(name="meta-product", packages=[])

    assert manager.create_layer_patch_branch(task) == (
        "bb-remediate/patch/layer/meta-product"
    )
    git.create_branch.assert_called_once_with(
        worker,
        "bb-remediate/patch/layer/meta-product",
        "main",
    )


def test_workspace_manager_creates_layer_assessment_branch(
    tmp_path: Path,
) -> None:
    integration = tmp_path / "integration"
    worker = tmp_path / "worker"
    git = Mock()
    git.list_branches.return_value = []
    git.create_branch.return_value = True
    manager = WorkspaceManager(git, make_config(integration, worker))
    task = LayerRemediationTask(name="meta-product", packages=[])

    assert manager.create_layer_assessment_branch(task) == (
        "bb-remediate/assessment/layer/meta-product"
    )
    git.create_branch.assert_called_once_with(
        worker,
        "bb-remediate/assessment/layer/meta-product",
        "main",
    )


def test_workspace_manager_requires_a_workspace_root() -> None:
    with pytest.raises(ValueError, match="At least one workspace"):
        WorkspaceManager(GitClient(), make_config())


def test_task_branch_names_do_not_collide_after_slug_normalization() -> None:
    first = WorkspaceManager._task_branch("patch/", "name/one")
    second = WorkspaceManager._task_branch("patch/", "name one")
    canonical = WorkspaceManager._task_branch("patch/", "name-one")

    assert len({first, second, canonical}) == 3


def test_workspace_manager_rejects_shared_build_directory(tmp_path: Path) -> None:
    config = make_config(tmp_path / "integration", tmp_path / "worker")
    config.bitbake_build_dir = tmp_path / "shared-build"

    with pytest.raises(ValueError, match="must not share a build directory"):
        WorkspaceManager(GitClient(), config)


def test_workspace_manager_rejects_duplicate_roots(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="roots must be distinct"):
        WorkspaceManager(GitClient(), make_config(tmp_path, tmp_path / "."))


def test_task_workspace_captures_bitbake_and_ai_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "repo"
    build_dir = root / "build"
    build_dir.mkdir(parents=True)
    init_script = tmp_path / "oe-init-build-env"
    init_script.write_text(
        'export BBPATH="$1/conf"\nexport TASK_ENV_MARKER="ready"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("TEST_AI_KEY", "secret-value")

    workspace = Workspace.prepare(
        root,
        tmp_path / "state",
        init_script=init_script,
        build_dir=Path("build"),
    )
    result = workspace.run(
        [
            "bash",
            "-c",
            'printf "%s|%s|%s" "$BBPATH" "$TASK_ENV_MARKER" "$TEST_AI_KEY"',
        ],
        capture_output=True,
    )

    assert workspace.root == root.resolve()
    assert workspace.build_dir == build_dir.resolve()
    assert result.stdout == f"{build_dir}/conf|ready|secret-value"


def test_worker_branch_is_pushed_and_fetched_for_integration(
    tmp_path: Path,
    repository: Path,
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")

    worker = tmp_path / "worker"
    subprocess.run(
        ["git", "clone", str(remote), str(worker)],
        check=True,
        capture_output=True,
        text=True,
    )
    run_git(worker, "config", "user.name", "Test User")
    run_git(worker, "config", "user.email", "test@example.com")

    manager = WorkspaceManager(
        GitClient(),
        make_config(repository, worker),
    )
    task = make_package_task()
    workspace = manager.get_workspace(task)
    task.feature_branch = manager.create_patch_branch(task, workspace)
    (worker / "tracked.txt").write_text("patched\n", encoding="utf-8")

    assert manager.publish_branch(task, workspace)
    assert manager.recreate_staging_branch()
    assert manager.collect_on_staging(
        task, workspace, feature_head=run_git(worker, "rev-parse", "HEAD")
    )
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "patched\n"


@pytest.mark.parametrize("separate", [False, True])
@pytest.mark.parametrize("layer", [False, True])
@pytest.mark.parametrize("remote_change", ["none", "advance", "delete"])
def test_staging_build_checks_fresh_remote_head(
    tmp_path: Path, repository: Path, separate: bool, layer: bool, remote_change: str
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    roots = [repository]
    if separate:
        worker = tmp_path / "worker"
        run_git(tmp_path, "clone", str(remote), str(worker))
        run_git(worker, "config", "user.name", "Test User")
        run_git(worker, "config", "user.email", "test@example.com")
        roots.append(worker)
    config = make_config(*roots)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(GitClient(), config)
    bitbake = Mock()
    backend = Mock(spec=PullRequestBackend)
    backend.create_pull_request.return_value = "pr"
    remediator = Remediator(
        config, manager, Mock(spec=AssessmentEngine), Mock(spec=PatchEngine),
        bitbake, backend, Mock(), Mock(),
    )
    assert manager.recreate_staging_branch()
    task = (
        LayerRemediationTask(name="meta-product", packages=[])
        if layer else make_package_task()
    )
    workspace = manager.get_workspace(task)
    task.feature_branch = (
        manager.create_layer_patch_branch(task, workspace)
        if layer else manager.create_patch_branch(task, workspace)
    )
    (workspace.root / "patch.txt").write_text("tested\n")

    def build(_workspace: Workspace, _image: str) -> bool:
        staged = run_git(repository, "rev-parse", "HEAD")
        tested = run_git(workspace.root, "rev-parse", f"origin/{task.feature_branch}")
        run_git(repository, "merge-base", "--is-ancestor", tested, staged)
        if remote_change == "delete":
            run_git(repository, "push", "origin", f":refs/heads/{task.feature_branch}")
        elif remote_change == "advance":
            other = tmp_path / "other"
            run_git(tmp_path, "clone", "--branch", task.feature_branch, str(remote), str(other))
            run_git(other, "config", "user.name", "Test User")
            run_git(other, "config", "user.email", "test@example.com")
            (other / "concurrent.txt").write_text("concurrent\n")
            run_git(other, "add", "concurrent.txt")
            run_git(other, "commit", "-m", "concurrent change")
            run_git(other, "push")
        return True

    bitbake.build_image.side_effect = build
    result = remediator._integrate_and_publish(task, workspace)
    assert result is (remote_change == "none")
    assert backend.create_pull_request.call_count == (remote_change == "none")
    if remote_change == "advance":
        assert run_git(tmp_path / "other", "rev-parse", "HEAD") == run_git(
            repository, "ls-remote", "origin", f"refs/heads/{task.feature_branch}"
        ).split()[0]


@pytest.mark.parametrize("separate", [False, True])
def test_staging_rejects_published_head_changed_before_collection(
    tmp_path: Path, repository: Path, separate: bool
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "-u", "origin", "main")
    roots = [repository]
    if separate:
        worker = tmp_path / "worker"
        run_git(tmp_path, "clone", str(remote), str(worker))
        run_git(worker, "config", "user.name", "Test User")
        run_git(worker, "config", "user.email", "test@example.com")
        roots.append(worker)
    manager = WorkspaceManager(GitClient(), make_config(*roots))
    assert manager.recreate_staging_branch()
    task = make_package_task()
    workspace = manager.get_workspace(task)
    task.feature_branch = manager.create_patch_branch(task, workspace)
    (workspace.root / "patch.txt").write_text("first\n")
    assert manager.publish_branch(task, workspace)
    tested_head = run_git(workspace.root, "rev-parse", "HEAD")
    (workspace.root / "patch.txt").write_text("second\n")
    assert manager.publish_branch(task, workspace)
    assert not manager.collect_on_staging(task, workspace, feature_head=tested_head)
    assert not (repository / "patch.txt").exists()


def test_staging_merges_all_commits_from_feature_branch(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")
    worker = tmp_path / "worker"
    subprocess.run(
        ["git", "clone", str(remote), str(worker)],
        check=True,
        capture_output=True,
        text=True,
    )
    run_git(worker, "config", "user.name", "Test User")
    run_git(worker, "config", "user.email", "test@example.com")
    task = make_package_task("multi-commit")
    manager = WorkspaceManager(
        GitClient(),
        make_config(repository, worker),
    )
    workspace = manager.get_workspace(task)
    branch = manager.create_patch_branch(task, workspace)
    (worker / "first.txt").write_text("first\n", encoding="utf-8")
    run_git(worker, "add", "first.txt")
    run_git(worker, "commit", "-m", "first change")
    (worker / "second.txt").write_text("second\n", encoding="utf-8")
    run_git(worker, "add", "second.txt")
    run_git(worker, "commit", "-m", "second change")

    assert manager.publish_branch(task, workspace, branch)
    assert manager.recreate_staging_branch()
    assert manager.collect_on_staging(
        task, workspace, feature_head=run_git(worker, "rev-parse", "HEAD")
    )
    assert (repository / "first.txt").read_text(encoding="utf-8") == "first\n"
    assert (repository / "second.txt").read_text(encoding="utf-8") == "second\n"


def test_scheduler_publishes_before_reassigning_workspace(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    run_git(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    run_git(repository, "remote", "add", "origin", str(remote))
    run_git(repository, "push", "--set-upstream", "origin", "main")
    manager = WorkspaceManager(GitClient(), make_config(repository))
    tasks = [make_package_task("first"), make_package_task("second")]
    published: list[str] = []

    def prepare(task: PackageRemediationTask, workspace: Workspace) -> bool:
        task.feature_branch = manager.create_patch_branch(task, workspace)
        return True

    def patch(task: PackageRemediationTask, workspace: Workspace) -> bool:
        (workspace.root / f"{task.name}.txt").write_text(task.name, encoding="utf-8")
        return True

    def publish(task: PackageRemediationTask, workspace: Workspace) -> bool:
        assert run_git(workspace.root, "branch", "--show-current") == task.feature_branch
        published.append(task.name)
        return manager.publish_branch(task, workspace)

    scheduler = PatchScheduler(manager.get_workspace, prepare, patch, publish)
    assert scheduler.run(tasks)
    assert published == ["first", "second"]
    for task in tasks:
        assert run_git(
            tmp_path, f"--git-dir={remote}", "show",
            f"{task.feature_branch}:{task.name}.txt",
        ) == task.name
