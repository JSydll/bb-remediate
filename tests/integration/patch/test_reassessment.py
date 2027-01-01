"""Propose strategy and fixed-version changes for renewed review.

Allow unrelated work to proceed while protecting published work and changed records.
"""

from unittest.mock import create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching import PatchResult, RemediationRecordChange, UpstreamPatcher
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace
from tests.helpers.environment import RECIPE, VULNERABILITY, WorkflowEnv


def _prepare_revision(workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch) -> str:
    path = workflow.seed_record(strategy="layer_revision_update")
    record = yaml.safe_load(workflow.git.remote_tree("main")[path])
    record["first_fixed_version"] = "2.0"
    workflow.git.advance_remote("main", {path: yaml.safe_dump(record)})
    manager = create_autospec(LayerSetupManager, instance=True)
    monkeypatch.setattr(cli, "LayerSetupManager", lambda *args: manager)
    return path


def _fixed_version_change(task: LayerRemediationTask) -> PatchResult:
    record = task.package_tasks[0].records[VULNERABILITY]
    return PatchResult(
        False,
        (
            RemediationRecordChange(
                record.source_path,
                record.recipe,
                record.layer,
                record.vulnerability_id,
                "Revision evidence indicates a later fixed version",
                first_fixed_version="2.1",
            ),
        ),
    )


@pytest.mark.case(id="STRATEGY-REVIEW-ALTERNATIVE")
def test_failed_upstream_patch_requires_review_of_updated_strategy(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Propose the next strategy without applying it before review."""
    record_path = workflow.seed_record(strategy="upstream_patch_backport")
    upstream = create_autospec(UpstreamPatcher, instance=True)
    upstream.patch.return_value = False
    monkeypatch.setattr(cli, "OpenEmbeddedPatcher", lambda config, trust=True: upstream)

    assert workflow.run("patch") == 1

    branch = f"bb-remediate/assessment/strategy/{RECIPE}"
    assert workflow.pull_requests.branches() == [branch]
    original = yaml.safe_load(workflow.git.remote_tree("main")[record_path])
    proposed_tree = workflow.git.remote_tree(branch)
    proposed = yaml.safe_load(proposed_tree[record_path])
    assert original["strategy"] == "upstream_patch_backport"
    assert proposed["strategy"] == "custom_patch"
    assert proposed["vulnerability_id"] == original["vulnerability_id"]
    assert proposed["summary"] == original["summary"]
    assert set(proposed_tree) == {record_path}
    assert workflow.code_patcher.patched == []
    assert f"bb-remediate/patch/{RECIPE}" not in workflow.git.pushed(workflow.workspace)

    assert workflow.run("patch") == 0
    assert workflow.code_patcher.patched == []
    assert upstream.patch.call_count == 1

    workflow.merge_pull_request("PR-1")
    assert workflow.run("patch") == 0
    assert [task.name for task, _ in workflow.code_patcher.patched] == [RECIPE]
    assert workflow.pull_requests.branches() == [f"bb-remediate/patch/{RECIPE}"]


@pytest.mark.case(id="STRATEGY-REVIEW-ALTERNATIVE")
def test_unrelated_package_proceeds_while_strategy_review_is_pending(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pending reassessment blocks its own package, not unrelated packages."""
    workflow.write_sbom(
        {
            "alpha": ("1.0", ["CVE-2025-1001"]),
            "beta": ("1.0", ["CVE-2025-1002"]),
        }
    )
    workflow.seed_record(
        recipe="alpha",
        vulnerability="CVE-2025-1001",
        version="1.0",
        severity="HIGH",
        strategy="upstream_patch_backport",
    )
    workflow.seed_record(
        recipe="beta",
        vulnerability="CVE-2025-1002",
        version="1.0",
        severity="MEDIUM",
    )
    upstream = create_autospec(UpstreamPatcher, instance=True)
    upstream.patch.return_value = False
    monkeypatch.setattr(cli, "OpenEmbeddedPatcher", lambda config, trust=True: upstream)
    assert workflow.run("patch") == 1

    assert workflow.run("patch") == 0

    assert upstream.patch.call_count == 1
    assert [task.name for task, _ in workflow.code_patcher.patched] == ["beta"]
    assert set(workflow.pull_requests.branches()) == {
        "bb-remediate/assessment/strategy/alpha",
        "bb-remediate/patch/beta",
    }


@pytest.mark.case(id="STRATEGY-REVIEW-FIXED-VERSION-CHANGE")
def test_changed_fixed_version_updates_existing_record_for_review(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Revision evidence changes the approved record only on a review branch."""
    path = _prepare_revision(workflow, monkeypatch)
    patcher = create_autospec(RevisionPatcher, instance=True)
    patcher.can_continue.return_value = False
    patcher.patch.side_effect = lambda task, workspace: _fixed_version_change(task)
    monkeypatch.setattr(cli, "RevisionPatcher", lambda **kwargs: patcher)

    assert workflow.run("patch") == 1

    branch = f"bb-remediate/assessment/strategy/{RECIPE}"
    assert workflow.pull_requests.branches() == [branch]
    original = yaml.safe_load(workflow.git.remote_tree("main")[path])
    proposed_tree = workflow.git.remote_tree(branch)
    proposed = yaml.safe_load(proposed_tree[path])
    assert original["first_fixed_version"] == "2.0"
    assert proposed["first_fixed_version"] == "2.1"
    assert proposed["strategy"] == original["strategy"]
    assert proposed["vulnerability_id"] == original["vulnerability_id"]
    assert set(proposed_tree) == {path}
    assert workflow.bitbake.builds == []

    assert workflow.run("patch") == 0
    patcher.patch.assert_called_once()


@pytest.mark.case(id="STRATEGY-PRESERVE-PUBLISHED-OR-STALE-PATCH")
@pytest.mark.parametrize("conflict", ["stale", "published"])
def test_revision_reassessment_never_overwrites_concurrent_work(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    conflict: str,
) -> None:
    """Changed records or published patch branches prevent reassessment."""
    path = _prepare_revision(workflow, monkeypatch)
    patcher = create_autospec(RevisionPatcher, instance=True)
    patcher.can_continue.return_value = False

    def patch(task: LayerRemediationTask, workspace: Workspace) -> PatchResult:
        if conflict == "stale":
            record = yaml.safe_load(workflow.git.remote_tree("main")[path])
            record["summary"] = "Changed by reviewer"
            workflow.git.advance_remote("main", {path: yaml.safe_dump(record)})
        else:
            (workspace.root / "layer-change.txt").write_text(
                "published\n", encoding="utf-8"
            )
            assert workflow.git.commit(
                workspace.root, "Publish concurrent work", all_changes=True
            )
            assert task.feature_branch is not None
            assert workflow.git.push_branch(workspace.root, task.feature_branch)
        return _fixed_version_change(task)

    patcher.patch.side_effect = patch
    monkeypatch.setattr(cli, "RevisionPatcher", lambda **kwargs: patcher)

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.created == []
    assert (
        f"bb-remediate/assessment/strategy/{RECIPE}"
        not in workflow.git.remote_branches()
    )
    if conflict == "stale":
        assert yaml.safe_load(workflow.git.remote_tree("main")[path])["summary"] == (
            "Changed by reviewer"
        )
        assert "Record changed since assessment" in caplog.text
    else:
        assert (
            workflow.git.remote_tree("bb-remediate/patch/layer/core")[
                "layer-change.txt"
            ]
            == "published\n"
        )
        assert "Cannot discard published or mismatched patch" in caplog.text
