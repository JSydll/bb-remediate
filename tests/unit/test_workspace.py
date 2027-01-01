"""Tests for workspaces and Git operations."""

from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest
import yaml

from bb_remediate.adapters.bitbake.bitbake_layers import LayerInfo
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.adapters.pullrequest_backend import PullRequestBackend
from bb_remediate.assessment.assessment_engine import AssessmentEngine
from bb_remediate.assessment.layer_assessor import LayerAssessor
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching import RemediationRecordChange
from bb_remediate.patching.package_upgrade_strategy import PackageUpgradeAction
from bb_remediate.patching.patch_engine import PatchEngine
from bb_remediate.patching.patch_scheduler import PatchScheduler
from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.patching.revision_strategy import (
    RevisionCandidate,
    StrategyEvaluation,
    StrategyOutcome,
)
from bb_remediate.remediator import Remediator
from bb_remediate.tasks import (
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace
from bb_remediate.workspace_manager import WorkspaceManager
from tests.helpers import fake_git


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    workspace = tmp_path / "repo"
    workspace.mkdir()
    fake_git.prepare(workspace, "init", "--initial-branch=main")
    fake_git.prepare(workspace, "config", "user.name", "Test User")
    fake_git.prepare(workspace, "config", "user.email", "test@example.com")
    (workspace / "tracked.txt").write_text("base\n", encoding="utf-8")
    fake_git.prepare(workspace, "add", "tracked.txt")
    fake_git.prepare(workspace, "commit", "-m", "initial")
    return workspace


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
    git = fake_git.client()

    assert git.current_branch(repository) == "main"
    assert git.head_commit(repository) == fake_git.prepare(
        repository, "rev-parse", "HEAD"
    )
    assert git.head_commit_at_ref(repository, "HEAD") == git.head_commit(repository)
    assert git.is_clean(repository)
    assert git.create_branch(repository, "feature/test", "main")
    assert git.current_branch(repository) == "feature/test"
    assert git.list_branches(repository, "feature/") == ["feature/test"]

    (repository / "untracked.txt").write_text("dirty\n", encoding="utf-8")
    assert not git.is_clean(repository)
    assert not git.checkout_branch(repository, "main")
    assert git.current_branch(repository) == "feature/test"


def test_origin_url_and_matching_handle_missing_and_multiple_urls(
    repository: Path, tmp_path: Path
) -> None:
    client = fake_git.client()
    url = str(tmp_path / "source")
    with pytest.raises(RuntimeError, match="Expected one origin URL"):
        client.get_origin_url(repository)
    assert not client.origin_matches(repository, url)

    fake_git.prepare(repository, "remote", "add", "origin", url)
    assert client.get_origin_url(repository) == url
    assert client.origin_matches(repository, url)

    fake_git.prepare(
        repository, "remote", "set-url", "--push", "origin", str(tmp_path / "push")
    )
    assert client.origin_matches(repository, url, fetch_only=True)
    assert not client.origin_matches(repository, url)
    fake_git.prepare(repository, "remote", "set-url", "--push", "origin", url)
    fake_git.prepare(
        repository,
        "remote",
        "set-url",
        "--push",
        "--add",
        "origin",
        str(tmp_path / "push"),
    )
    assert not client.origin_matches(repository, url)

    fake_git.prepare(
        repository, "config", "--add", "remote.origin.url", str(tmp_path / "other")
    )
    with pytest.raises(RuntimeError, match="Expected one origin URL"):
        client.get_origin_url(repository)
    assert not client.origin_matches(repository, url, fetch_only=True)


def test_head_commit_at_ref_accepts_references_and_rejects_invalid_values(
    repository: Path,
) -> None:
    git = fake_git.client()
    commit = git.head_commit(repository)
    fake_git.prepare(repository, "tag", "release")

    assert git.head_commit_at_ref(repository, "main") == commit
    assert git.head_commit_at_ref(repository, "release") == commit
    assert git.head_commit_at_ref(repository, commit) == commit
    for invalid in ("missing", "--all"):
        with pytest.raises(RuntimeError, match="Unable to resolve"):
            git.head_commit_at_ref(repository, invalid)


def test_discard_changes_refuses_nested_repository(repository: Path) -> None:
    nested = repository / "nested"
    nested.mkdir()
    fake_git.prepare(nested, "init")
    (nested / "data.txt").write_text("keep\n")
    (repository / "tracked.txt").write_text("partial patch\n")

    assert not fake_git.client().discard_changes(repository)
    assert (nested / "data.txt").read_text() == "keep\n"
    assert (repository / "tracked.txt").read_text() == "partial patch\n"


@pytest.mark.parametrize("reason", ["published", "mismatched"])
def test_discard_unpublished_work_rejects_unsafe_branch(
    repository: Path, tmp_path: Path, reason: str
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    task = make_package_task()
    task.feature_branch = manager.create_patch_branch(task, repository)
    if reason == "published":
        fake_git.prepare(repository, "push", "origin", task.feature_branch)
    else:
        task.feature_branch = "bb-remediate/patch/other"
    (repository / "tracked.txt").write_text("partial patch\n")

    assert not manager.discard_unpublished_work(task, repository)
    assert (repository / "tracked.txt").read_text() == "partial patch\n"
    assert manager.git.current_branch(repository) == manager.get_patch_branch_name(task)


@pytest.mark.parametrize("location", ["local", "remote"])
def test_reassessment_does_not_replace_existing_branch(
    repository: Path, tmp_path: Path, location: str
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    branch = "bb-remediate/assessment/strategy/package-a"
    fake_git.prepare(repository, "branch", branch)
    if location == "remote":
        fake_git.prepare(repository, "push", "origin", branch)
        fake_git.prepare(repository, "branch", "-d", branch)
    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    with pytest.raises(RuntimeError, match="manual resolution"):
        manager.create_reassessment_branch(make_package_task(), repository)
    assert manager.git.current_branch(repository) == "main"
    assert fake_git.prepare(
        repository, "rev-parse", branch if location == "local" else f"origin/{branch}"
    ) == (fake_git.prepare(repository, "rev-parse", "HEAD"))


def test_local_only_assessment_branch_is_not_resumed(
    repository: Path, tmp_path: Path
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    branch = "bb-remediate/assessment/package-a"
    fake_git.prepare(repository, "branch", branch)
    manager = WorkspaceManager(fake_git.client(), make_config(repository))

    with pytest.raises(RuntimeError, match="manual resolution"):
        manager.create_assessment_branch(make_package_task(), repository)
    assert manager.git.current_branch(repository) == "main"


def test_new_review_push_does_not_replace_racing_branch(
    repository: Path, tmp_path: Path
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    git = fake_git.client()
    assert git.create_branch(repository, "review", "main")
    (repository / "tracked.txt").write_text("our review\n")
    fake_git.prepare(repository, "commit", "-am", "our review")
    fake_git.prepare(repository, "push", "origin", "main:refs/heads/review")
    assert not git.push_branch(repository, "review", only_if_absent=True)
    assert fake_git.prepare(
        repository, "ls-remote", "origin", "refs/heads/review"
    ).split()[0] == (fake_git.prepare(repository, "rev-parse", "main"))


@pytest.mark.parametrize("pr_succeeds", [True, False])
@pytest.mark.parametrize("review_kind", ["fixed_version", "strategy"])
def test_dirty_patch_publishes_only_reassessment(
    repository: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    pr_succeeds: bool,
    review_kind: str,
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    config.remediation_records_dir = repository / "remediation-records"
    manager = WorkspaceManager(fake_git.client(), config)
    engine = AssessmentEngine(None, config, layer_assessor=Mock(spec=LayerAssessor))
    record = RemediationRecord(
        "CVE-1",
        "curl",
        "meta-product",
        "1.0",
        "1.1",
        "original",
        [],
        "reason",
        "context",
        PatcherStrategy.PACKAGE_UPGRADE,
        "HIGH",
        assessment_status="affected",
    )
    package = PackageRemediationTask("curl", "meta-product", "1.0", {"CVE-1": record})
    (repository / ".gitignore").write_text("*.cache\n")
    assert engine.persist_package_records(package, repository)
    fake_git.prepare(repository, "add", "remediation-records", ".gitignore")
    fake_git.prepare(repository, "commit", "-m", "approved record")
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    other = tmp_path / "other"
    fake_git.prepare(tmp_path, "clone", str(remote), str(other))
    fake_git.prepare(other, "config", "user.name", "Test User")
    fake_git.prepare(other, "config", "user.email", "test@example.com")
    (other / "other.txt").write_text("unrelated upstream change\n")
    fake_git.prepare(other, "add", "other.txt")
    fake_git.prepare(other, "commit", "-m", "unrelated upstream change")
    fake_git.prepare(other, "push")
    layer = LayerRemediationTask(
        name="meta-product",
        package_tasks=[package],
    )
    layer.records_commit = fake_git.prepare(repository, "rev-parse", "main")
    candidate = RevisionCandidate(
        PatcherStrategy.PACKAGE_UPGRADE,
        PackageUpgradeAction("curl", "1.5"),
        frozenset({("curl", "CVE-1")}),
        1,
        (),
    )

    class Strategy:
        name = PatcherStrategy.PACKAGE_UPGRADE

        def evaluate(self, task, workspace):
            return StrategyEvaluation((candidate,))

        def execute(self, candidate, task, workspace):
            (workspace.root / "tracked.txt").write_text("committed patch\n")
            fake_git.prepare(workspace.root, "add", "tracked.txt")
            fake_git.prepare(workspace.root, "commit", "-m", "incomplete patch")
            (workspace.root / "tracked.txt").write_text("partial patch\n")
            (workspace.root / "untracked.txt").write_text("patch output\n")
            (workspace.root / "patch[1].txt").write_text("patch output\n")
            (workspace.root / "staged.txt").write_text("patch output\n")
            fake_git.prepare(workspace.root, "add", "staged.txt")
            (workspace.root / "build.cache").write_text("preserve build cache\n")
            if review_kind == "strategy":
                return StrategyOutcome(False, reason="No solution")
            return StrategyOutcome(
                True,
                record_changes=(
                    RemediationRecordChange(
                        record.source_path,
                        "curl",
                        "meta-product",
                        "CVE-1",
                        "First fixed version was discovered",
                        first_fixed_version="1.2",
                    ),
                ),
            )

    patch_engine = Mock(spec=PatchEngine)
    patch_engine.patch_layer.side_effect = RevisionPatcher((Strategy(),)).patch
    backend = Mock(spec=PullRequestBackend)
    backend.create_pull_request.return_value = pr_succeeds
    remediator = Remediator(
        config, manager, engine, patch_engine, Mock(), backend, Mock(), Mock()
    )
    workspace = manager.get_workspace(layer)
    layer.feature_branch = manager.create_layer_patch_branch(layer, workspace)

    assert not remediator._patch_one(layer, workspace)
    assert (repository / "tracked.txt").read_text() == "base\n"
    assert not (repository / "untracked.txt").exists()
    assert not (repository / "patch[1].txt").exists()
    assert not (repository / "staged.txt").exists()
    assert (repository / "build.cache").read_text() == "preserve build cache\n"
    assert layer.feature_branch not in manager.git.list_branches(
        repository, layer.feature_branch
    )
    assert manager.git.is_clean(repository)
    args = backend.create_pull_request.call_args.args
    assert "Updated assessment proposal" in args[3]
    assert (
        "First fixed version" if review_kind == "fixed_version" else "failed"
    ) in args[4]
    updated = yaml.safe_load(
        fake_git.prepare(repository, "show", f"origin/{args[1]}:{record.source_path}")
    )
    assert updated["first_fixed_version"] == (
        "1.2" if review_kind == "fixed_version" else "1.1"
    )
    assert updated["strategy"] == (
        "package_upgrade"
        if review_kind == "fixed_version"
        else "upstream_patch_backport"
    )
    assert updated["summary"] == "original"
    assert (
        fake_git.prepare(repository, "show", f"origin/{args[1]}:tracked.txt") == "base"
    )
    assert not manager.git.remote_branch_exists(repository, layer.feature_branch)
    if not pr_succeeds:
        assert "Unable to publish reassessment" in caplog.text


@pytest.mark.parametrize(
    "state", ["orphan", "open", "closed", "stale", "unsafe", "merged"]
)
def test_remote_review_recovery_and_gating(
    repository: Path, tmp_path: Path, state: str
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    config = make_config(repository)
    config.state_dir = tmp_path / "state"
    manager = WorkspaceManager(fake_git.client(), config)
    engine = AssessmentEngine(None, config, layer_assessor=Mock(spec=LayerAssessor))
    record = RemediationRecord(
        "CVE-1",
        "curl",
        "meta-product",
        "1.0",
        "1.1",
        "summary",
        [],
        "reason",
        "context",
        "package_upgrade",
        "HIGH",
        assessment_status="affected",
    )
    package = PackageRemediationTask("curl", "meta-product", "1.0", {"CVE-1": record})
    assert engine.persist_package_records(package, repository)
    fake_git.prepare(repository, "add", "remediation-records")
    fake_git.prepare(repository, "commit", "-m", "approved record")
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    branch = manager.get_reassessment_branch_name(package)
    fake_git.prepare(repository, "switch", "-c", branch)
    assert record.source_path is not None
    path = repository / record.source_path
    payload = yaml.safe_load(path.read_text())
    payload["strategy"] = "custom_patch"
    payload["recommendation_rationale"] += "\nRequires review"
    path.write_text(yaml.safe_dump(payload))
    if state == "unsafe":
        (repository / "tracked.txt").write_text("unrelated\n")
    fake_git.prepare(repository, "add", ".")
    fake_git.prepare(repository, "commit", "-m", "review")
    fake_git.prepare(repository, "push", "origin", branch)
    fake_git.prepare(repository, "switch", "main")
    if state == "stale":
        payload = yaml.safe_load(path.read_text())
        payload["summary"] = "changed by reviewer"
        path.write_text(yaml.safe_dump(payload))
        fake_git.prepare(repository, "commit", "-am", "change record")
        fake_git.prepare(repository, "push", "origin", "main")
    elif state == "merged":
        fake_git.prepare(repository, "merge", "--no-ff", "--no-edit", branch)
        fake_git.prepare(repository, "push", "origin", "main")
    assert manager.git.fetch_ref(repository, "main")
    backend = Mock(spec=PullRequestBackend)
    backend.list_open.return_value = {"pr": branch} if state == "open" else {}
    backend.list_all.return_value = (
        {"pr": (branch, state.upper())} if state in {"open", "closed", "merged"} else {}
    )
    backend.create_pull_request.return_value = "new-pr"
    remediator = Remediator(
        config, manager, engine, Mock(), Mock(), backend, Mock(), Mock()
    )

    blocked = remediator._get_blocked_package_tasks([package])

    assert blocked == (set() if state == "merged" else {("meta-product", "curl")})
    if state == "orphan":
        backend.create_pull_request.assert_called_once()
        assert backend.create_pull_request.call_args.args[1] == branch
    else:
        backend.create_pull_request.assert_not_called()


def test_git_client_cherry_pick_and_recreate_branch(repository: Path) -> None:
    git = fake_git.client()
    assert git.create_branch(repository, "feature/fix", "main")
    (repository / "tracked.txt").write_text("fixed\n", encoding="utf-8")
    fake_git.prepare(repository, "commit", "-am", "apply fix")
    assert git.checkout_branch(repository, "main")
    assert git.cherry_pick(repository, "feature/fix")
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "fixed\n"

    assert git.create_branch(repository, "staging", "main")
    (repository / "tracked.txt").write_text("staging-only\n", encoding="utf-8")
    fake_git.prepare(repository, "commit", "-am", "temporary staging change")
    assert git.checkout_branch(repository, "main")
    assert git.synchronize_branch(repository, "staging", "main")
    assert git.current_branch(repository) == "staging"
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "fixed\n"


def test_git_client_commits_only_selected_paths(repository: Path) -> None:
    git = fake_git.client()
    record_path = Path("remediation-records/CVE-2025-1234.yaml")
    target = repository / record_path
    target.parent.mkdir()
    target.write_text("vulnerability_id: CVE-2025-1234\n", encoding="utf-8")

    assert git.commit(repository, "Add assessment record", paths=[record_path])
    assert git.is_clean(repository)
    assert fake_git.prepare(repository, "log", "-1", "--format=%s") == (
        "Add assessment record"
    )


def test_git_client_is_clean_can_allow_selected_paths(repository: Path) -> None:
    git = fake_git.client()
    (repository / "tracked.txt").write_text("changed\n", encoding="utf-8")
    (repository / "untracked.txt").write_text("new\n", encoding="utf-8")

    assert git.is_clean(
        repository,
        allowed_paths=[Path("tracked.txt"), Path("untracked.txt")],
    )
    assert git.is_clean(
        repository,
        allowed_paths=[Path("tracked.txt"), Path("untracked.txt")],
        require_clean_index=True,
    )
    assert not git.is_clean(repository, allowed_paths=[Path("tracked.txt")])
    fake_git.prepare(repository, "add", "tracked.txt")
    assert not git.is_clean(
        repository,
        allowed_paths=[Path("tracked.txt"), Path("untracked.txt")],
        require_clean_index=True,
    )
    assert not git.is_clean(repository)


def test_git_client_reads_remediation_records_from_a_branch(repository: Path) -> None:
    git = fake_git.client()
    record_path = Path("remediation-records/CVE-2025-1234.yaml")
    record = repository / record_path
    record.parent.mkdir()
    record.write_text("vulnerability_id: CVE-2025-1234\n", encoding="utf-8")
    assert git.commit(repository, "Add assessment record", paths=[record_path])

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
    git.remote_branch_exists.return_value = False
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
        "origin/main",
    )


def test_workspace_manager_collects_task_into_staging(tmp_path: Path) -> None:
    integration = tmp_path / "integration"
    worker = tmp_path / "worker"
    git = Mock()
    git.is_clean.return_value = True
    git.checkout_branch.return_value = True
    git.is_merged.return_value = False
    git.list_branches.return_value = ["bb-remediate/patch/package-a"]
    git.head_commit_at_ref.return_value = "feature-head"
    git.merge_branch.return_value = True
    manager = WorkspaceManager(git, make_config(integration, worker))

    assert manager.collect_on_staging(make_package_task(), feature_head="feature-head")
    git.checkout_branch.assert_called_once_with(integration, "bb-remediate/staging")
    git.fetch_ref.assert_called_once_with(
        integration,
        "bb-remediate/patch/package-a",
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
    task = LayerRemediationTask(name="meta-product")

    assert manager.create_layer_patch_branch(task) == (
        "bb-remediate/patch/layer/meta-product"
    )
    git.create_branch.assert_called_once_with(
        worker,
        "bb-remediate/patch/layer/meta-product",
        "origin/main",
    )


def test_workspace_manager_creates_layer_assessment_branch(
    tmp_path: Path,
) -> None:
    integration = tmp_path / "integration"
    worker = tmp_path / "worker"
    git = Mock()
    git.list_branches.return_value = []
    git.remote_branch_exists.return_value = False
    git.create_branch.return_value = True
    manager = WorkspaceManager(git, make_config(integration, worker))
    task = LayerRemediationTask(name="meta-product")

    assert manager.create_layer_assessment_branch(task) == (
        "bb-remediate/assessment/layer/meta-product"
    )
    git.create_branch.assert_called_once_with(
        worker,
        "bb-remediate/assessment/layer/meta-product",
        "origin/main",
    )


def test_workspace_manager_requires_a_workspace_root() -> None:
    with pytest.raises(ValueError, match="At least one workspace"):
        WorkspaceManager(fake_git.client(), make_config())


def test_task_branch_names_do_not_collide_after_slug_normalization() -> None:
    first = WorkspaceManager._task_branch("patch/", "name/one")
    second = WorkspaceManager._task_branch("patch/", "name one")
    canonical = WorkspaceManager._task_branch("patch/", "name-one")

    assert len({first, second, canonical}) == 3


def test_workspace_manager_rejects_shared_build_directory(tmp_path: Path) -> None:
    config = make_config(tmp_path / "integration", tmp_path / "worker")
    config.bitbake_build_dir = tmp_path / "shared-build"

    with pytest.raises(ValueError, match="must not share a build directory"):
        WorkspaceManager(fake_git.client(), config)


def test_workspace_manager_rejects_duplicate_roots(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="roots must be distinct"):
        WorkspaceManager(fake_git.client(), make_config(tmp_path, tmp_path / "."))


def test_workspace_manager_requires_synchronizer_for_layer_tasks(
    tmp_path: Path,
) -> None:
    manager = WorkspaceManager(Mock(spec=GitClient), make_config(tmp_path))
    with pytest.raises(RuntimeError, match="synchronization is not configured"):
        manager.enable_layer_synchronization()


def test_workspace_collects_multiple_layer_pins_and_restores_both_checkouts(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, first, second, resolver = sync_case
    root = workspace.root
    second_source = root.parent / "second-source"
    second_source.mkdir()
    fake_git.prepare(second_source, "init", "-q")
    fake_git.prepare(second_source, "config", "user.email", "test@example.com")
    fake_git.prepare(second_source, "config", "user.name", "Test")
    (second_source / "recipe.bb").write_text("old", encoding="utf-8")
    fake_git.prepare(second_source, "add", "recipe.bb")
    fake_git.prepare(second_source, "commit", "-qm", "old")
    second_old = fake_git.prepare(second_source, "rev-parse", "HEAD")
    (second_source / "recipe.bb").write_text("new", encoding="utf-8")
    fake_git.prepare(second_source, "commit", "-qam", "new")
    second_new = fake_git.prepare(second_source, "rev-parse", "HEAD")
    fake_git.prepare(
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
    fake_git.prepare(second_layer, "checkout", "-q", "--detach", second_old)
    fake_git.prepare(root, "add", ".gitmodules", "layers/second")
    fake_git.prepare(root, "commit", "-qm", "add second layer")
    resolver.bitbake_layers.show_layers.return_value = [
        LayerInfo("meta-example", layer, 5),
        LayerInfo("second", second_layer, 5),
    ]
    config = make_config(root)
    config.main_branch = fake_git.prepare(root, "branch", "--show-current")
    remote = root.parent / "product-remote.git"
    fake_git.prepare(root.parent, "init", "--bare", str(remote))
    fake_git.prepare(root, "remote", "add", "origin", str(remote))
    fake_git.prepare(root, "push", "-u", "origin", config.main_branch)
    manager = WorkspaceManager(fake_git.client(), config, resolver)
    assert manager.recreate_staging_branch()
    manager.enable_layer_synchronization()
    task = LayerRemediationTask(name="meta-example")
    task.feature_branch = manager.create_layer_patch_branch(task)

    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    fake_git.prepare(root, "add", "layers/meta")
    fake_git.prepare(root, "commit", "-qm", "first pin")
    fake_git.prepare(second_layer, "checkout", "-q", "--detach", second_new)
    fake_git.prepare(root, "add", "layers/second")
    fake_git.prepare(root, "commit", "-qm", "second pin")

    feature_head = fake_git.prepare(root, "rev-parse", "HEAD")
    fake_git.prepare(root, "push", "origin", task.feature_branch)
    assert manager.collect_layer_on_staging(task, feature_head=feature_head)
    fake_git.prepare(root, "merge-base", "--is-ancestor", feature_head, "HEAD")
    log = fake_git.prepare(root, "log", "--format=%s").splitlines()
    assert "first pin" in log and "second pin" in log
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == second
    assert fake_git.prepare(second_layer, "rev-parse", "HEAD") == second_new
    assert fake_git.prepare(root, "status", "--porcelain") == ""

    manager.create_layer_patch_branch(LayerRemediationTask(name="next"))
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == first
    assert fake_git.prepare(second_layer, "rev-parse", "HEAD") == second_old
    assert fake_git.prepare(root, "status", "--porcelain") == ""


def test_resumed_patch_synchronizes_layer_after_rebase(
    sync_case: tuple[Workspace, Path, str, str, LayerSetupManager],
) -> None:
    workspace, layer, first, second, resolver = sync_case
    root = workspace.root
    main = fake_git.prepare(root, "branch", "--show-current")
    remote = root.parent / "product-remote.git"
    fake_git.prepare(root.parent, "init", "--bare", str(remote))
    fake_git.prepare(root, "remote", "add", "origin", str(remote))
    fake_git.prepare(root, "push", "-u", "origin", main)
    config = make_config(root)
    config.main_branch = main
    manager = WorkspaceManager(fake_git.client(), config, resolver)
    manager.enable_layer_synchronization()
    task = LayerRemediationTask(name="meta-example")
    task.feature_branch = manager.create_layer_patch_branch(task)
    (root / "patch.txt").write_text("patch", encoding="utf-8")
    assert manager.publish_branch(task, workspace)

    fake_git.prepare(root, "switch", "-q", main)
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    fake_git.prepare(root, "add", "layers/meta")
    fake_git.prepare(root, "commit", "-qm", "update layer on main")
    fake_git.prepare(root, "push", "origin", main)

    task.feature_branch = manager.create_layer_patch_branch(task)
    assert task.is_resumable
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == first
    assert manager.rebase_patch_branch(task, workspace)
    assert fake_git.prepare(layer, "rev-parse", "HEAD") == second
    assert fake_git.prepare(root, "status", "--porcelain") == ""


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
    run = Mock(
        return_value=CompletedProcess(
            [],
            0,
            f"BBPATH={build_dir}/conf\0TASK_ENV_MARKER=ready\0"
            "TEST_AI_KEY=secret-value\0".encode(),
            b"",
        )
    )
    workspace = Workspace.prepare(
        root,
        tmp_path / "state",
        init_script=init_script,
        build_dir=Path("build"),
        command_runner=run,
    )
    run.return_value = CompletedProcess(
        [], 0, f"{build_dir}/conf|ready|secret-value", ""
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


def test_workspace_run_supports_text_input_and_environment_removal(
    tmp_path: Path,
) -> None:
    run = Mock(return_value=CompletedProcess([], 0, "confirmed||updated", ""))
    workspace = Workspace(
        root=tmp_path,
        build_dir=tmp_path,
        state_dir=tmp_path / "state",
        env={"PATH": "/usr/bin", "STALE": "old", "KEEP": "value"},
        command_runner=run,
    )

    result = workspace.run(
        ["bash", "-c", 'read value; printf "%s|%s|%s" "$value" "$STALE" "$KEEP"'],
        input="confirmed\n",
        env={"KEEP": "updated"},
        unset_env=("STALE",),
        capture_output=True,
    )

    assert result.stdout == "confirmed||updated"


def test_worker_branch_is_pushed_and_fetched_for_integration(
    tmp_path: Path,
    repository: Path,
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "--set-upstream", "origin", "main")

    worker = tmp_path / "worker"
    fake_git.prepare(tmp_path, "clone", str(remote), str(worker))
    fake_git.prepare(worker, "config", "user.name", "Test User")
    fake_git.prepare(worker, "config", "user.email", "test@example.com")

    manager = WorkspaceManager(
        fake_git.client(),
        make_config(repository, worker),
    )
    task = make_package_task()
    workspace = manager.get_workspace(task)
    task.feature_branch = manager.create_patch_branch(task, workspace)
    (worker / "tracked.txt").write_text("patched\n", encoding="utf-8")

    assert manager.publish_branch(task, workspace)
    assert manager.recreate_staging_branch()
    assert manager.collect_on_staging(
        task, workspace, feature_head=fake_git.prepare(worker, "rev-parse", "HEAD")
    )
    assert (repository / "tracked.txt").read_text(encoding="utf-8") == "patched\n"


@pytest.mark.parametrize("published", [False, True])
def test_conflicting_local_patch_branch_is_preserved(
    tmp_path: Path, repository: Path, published: bool
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    branch = "bb-remediate/patch/package-a"
    fake_git.prepare(repository, "switch", "-c", branch)
    if published:
        fake_git.prepare(repository, "push", "origin", branch)
    (repository / "local.txt").write_text("keep\n")
    fake_git.prepare(repository, "add", "local.txt")
    fake_git.prepare(repository, "commit", "-m", "local work")
    local_head = fake_git.prepare(repository, "rev-parse", "HEAD")
    fake_git.prepare(repository, "switch", "main")

    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    with pytest.raises(RuntimeError, match="manual resolution"):
        manager.create_patch_branch(make_package_task(), repository)
    assert fake_git.prepare(repository, "rev-parse", branch) == local_head


def test_resumed_branch_rebases_and_staging_merges_all_commits(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    task = make_package_task()
    task.feature_branch = manager.create_patch_branch(task, repository)
    for name in ("first", "second"):
        (repository / f"{name}.txt").write_text(name)
        fake_git.prepare(repository, "add", f"{name}.txt")
        fake_git.prepare(repository, "commit", "-m", name)
    assert manager.publish_branch(task, repository)
    fake_git.prepare(repository, "switch", "main")
    (repository / "upstream.txt").write_text("upstream")
    fake_git.prepare(repository, "add", "upstream.txt")
    fake_git.prepare(repository, "commit", "-m", "upstream")
    fake_git.prepare(repository, "push", "origin", "main")
    task.feature_branch = manager.create_patch_branch(task, repository)
    assert task.is_resumable
    assert manager.rebase_patch_branch(task, repository)
    feature_head = fake_git.prepare(repository, "rev-parse", "HEAD")
    assert manager.recreate_staging_branch()
    assert manager.collect_on_staging(task, repository, feature_head=feature_head)
    assert (repository / "first.txt").read_text() == "first"
    assert (repository / "second.txt").read_text() == "second"
    assert (repository / "upstream.txt").read_text() == "upstream"


def test_rebase_does_not_overwrite_concurrent_remote_change(
    tmp_path: Path, repository: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "-u", "origin", "main")
    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    task = make_package_task()
    task.feature_branch = manager.create_patch_branch(task, repository)
    (repository / "patch.txt").write_text("patch")
    assert manager.publish_branch(task, repository)
    other = tmp_path / "other"
    fake_git.prepare(
        tmp_path, "clone", "--branch", task.feature_branch, str(remote), str(other)
    )
    fake_git.prepare(other, "config", "user.name", "Test User")
    fake_git.prepare(other, "config", "user.email", "test@example.com")
    original_rebase = manager.git.rebase_branch

    def concurrent_update(workspace: Path, upstream: str) -> bool:
        (other / "concurrent.txt").write_text("concurrent")
        fake_git.prepare(other, "add", "concurrent.txt")
        fake_git.prepare(other, "commit", "-m", "concurrent")
        fake_git.prepare(other, "push")
        assert manager.git.fetch_ref(workspace, task.feature_branch)
        return original_rebase(workspace, upstream)

    monkeypatch.setattr(manager.git, "rebase_branch", concurrent_update)
    assert not manager.rebase_patch_branch(task, repository)
    remote_head = fake_git.prepare(
        repository, "ls-remote", "origin", task.feature_branch
    ).split()[0]
    assert remote_head == fake_git.prepare(other, "rev-parse", "HEAD")


def test_scheduler_publishes_before_reassigning_workspace(
    tmp_path: Path, repository: Path
) -> None:
    remote = tmp_path / "remote.git"
    fake_git.prepare(tmp_path, "init", "--bare", "--initial-branch=main", str(remote))
    fake_git.prepare(repository, "remote", "add", "origin", str(remote))
    fake_git.prepare(repository, "push", "--set-upstream", "origin", "main")
    manager = WorkspaceManager(fake_git.client(), make_config(repository))
    tasks = [make_package_task("first"), make_package_task("second")]
    published: list[str] = []

    def prepare(task: PackageRemediationTask, workspace: Workspace) -> bool:
        task.feature_branch = manager.create_patch_branch(task, workspace)
        return True

    def patch(task: PackageRemediationTask, workspace: Workspace) -> bool:
        (workspace.root / f"{task.name}.txt").write_text(task.name, encoding="utf-8")
        return True

    def publish(task: PackageRemediationTask, workspace: Workspace) -> bool:
        assert (
            fake_git.prepare(workspace.root, "branch", "--show-current")
            == task.feature_branch
        )
        published.append(task.name)
        return manager.publish_branch(task, workspace)

    scheduler = PatchScheduler(manager.get_workspace, prepare, patch, publish)
    assert scheduler.run(tasks)
    assert published == ["first", "second"]
    for task in tasks:
        assert (
            fake_git.prepare(
                tmp_path,
                f"--git-dir={remote}",
                "show",
                f"{task.feature_branch}:{task.name}.txt",
            )
            == task.name
        )
