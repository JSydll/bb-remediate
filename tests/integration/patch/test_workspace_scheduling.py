"""Integrate layer work before package work and serialize multi-workspace staging."""

from unittest.mock import create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.layer_setup.manager import LayerSetupManager
from bb_remediate.patching import PatchResult
from bb_remediate.patching.revision_patcher import RevisionPatcher
from bb_remediate.tasks import LayerRemediationTask
from bb_remediate.workspace import Workspace
from tests.helpers.environment import WorkflowEnv


@pytest.mark.case(id="SCHED-LAYER-BEFORE-PACKAGE")
def test_layer_task_is_integrated_before_package_task(
    workflow: WorkflowEnv, monkeypatch: pytest.MonkeyPatch, patch_order_filename: str
) -> None:
    """A layer task is validated on staging before package patch integration."""
    workflow.write_sbom(
        {
            "alpha": ("1.0", ["CVE-2025-1001"]),
            "beta": ("1.0", ["CVE-2025-1002"]),
        }
    )
    path = workflow.seed_record(
        recipe="alpha",
        vulnerability="CVE-2025-1001",
        version="1.0",
        strategy="layer_revision_update",
    )
    payload = yaml.safe_load(workflow.git.remote_tree("main")[path])
    payload["first_fixed_version"] = "2.0"
    workflow.git.advance_remote("main", {path: yaml.safe_dump(payload)})
    workflow.seed_record(
        recipe="beta",
        vulnerability="CVE-2025-1002",
        version="1.0",
        severity="MEDIUM",
    )
    layer_manager = create_autospec(LayerSetupManager, instance=True)
    revision_patcher = create_autospec(RevisionPatcher, instance=True)
    revision_patcher.can_continue.return_value = False

    def patch_layer(task: LayerRemediationTask, workspace: Workspace) -> PatchResult:
        assert task.name == "core"
        assert [package.name for package in task.package_tasks] == ["alpha"]
        (workspace.root / "layer-change.txt").write_text(
            "layer change\n", encoding="utf-8"
        )
        return PatchResult(True)

    revision_patcher.patch.side_effect = patch_layer
    monkeypatch.setattr(cli, "LayerSetupManager", lambda *args: layer_manager)
    monkeypatch.setattr(cli, "RevisionPatcher", lambda **kwargs: revision_patcher)

    assert workflow.run("patch") == 0

    revision_patcher.patch.assert_called_once()
    layer_manager.synchronize_all.assert_called()
    assert [task.name for task, _ in workflow.code_patcher.patched] == ["beta"]
    first_tree, second_tree = (
        workflow.git.tree_at(head) for head in workflow.bitbake.built_heads
    )
    assert "layer-change.txt" in first_tree
    assert "patches/beta.patch" not in first_tree
    assert {"layer-change.txt", "patches/beta.patch"} <= second_tree.keys()
    assert [
        (entry["task"], entry["status"])
        for entry in workflow.patch_order(patch_order_filename)
    ] == [("core", "open"), ("beta", "pending")]


@pytest.mark.case(id="SCHED-MULTI-WORKSPACE")
def test_workers_patch_separately_and_staging_integrates_in_priority_order(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """Patch workers share an origin while builds run serially on staging."""
    first_worker = workflow.workspace.parent / "worker-one"
    second_worker = workflow.workspace.parent / "worker-two"
    first_worker.mkdir()
    second_worker.mkdir()
    workflow.configure(
        workspace_roots=[
            str(workflow.workspace),
            str(first_worker),
            str(second_worker),
        ]
    )
    workflow.write_sbom(
        {
            "alpha": ("1.0", ["CVE-2025-1001"]),
            "beta": ("1.0", ["CVE-2025-1002"]),
        }
    )
    workflow.seed_record(
        recipe="alpha", vulnerability="CVE-2025-1001", version="1.0", severity="HIGH"
    )
    workflow.seed_record(
        recipe="beta", vulnerability="CVE-2025-1002", version="1.0", severity="MEDIUM"
    )

    assert workflow.run("patch") == 0

    patch_roots = {
        task.name: workspace.root for task, workspace in workflow.code_patcher.patched
    }
    assert patch_roots == {"alpha": first_worker, "beta": second_worker}
    assert {workspace.root for workspace, _ in workflow.bitbake.builds} == {
        workflow.workspace
    }
    first_tree, second_tree = (
        workflow.git.tree_at(head) for head in workflow.bitbake.built_heads
    )
    assert "patches/alpha.patch" in first_tree
    assert "patches/beta.patch" not in first_tree
    assert {"patches/alpha.patch", "patches/beta.patch"} <= second_tree.keys()
    assert [
        (entry["task"], entry["status"])
        for entry in workflow.patch_order(patch_order_filename)
    ] == [("alpha", "open"), ("beta", "pending")]
    assert workflow.pull_requests.branches() == ["bb-remediate/patch/alpha"]
