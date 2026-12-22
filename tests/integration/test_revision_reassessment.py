"""Reassessment proposals produced by revision patching."""

from unittest.mock import create_autospec

import pytest
import yaml
from environment import RECIPE, VULNERABILITY, WorkflowEnv

from bb_remediate import cli
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching import PatchResult, RemediationRecordChange
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace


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
            assert workflow.git.commit_all(workspace.root, "Publish concurrent work")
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
