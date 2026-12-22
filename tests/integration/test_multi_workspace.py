"""Workflow scheduling across isolated patch workspaces."""

import pytest
from environment import WorkflowEnv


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
