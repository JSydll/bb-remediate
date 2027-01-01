"""Protect pending branches and handle invalid patch-order state during scheduling."""

import json

import pytest

from tests.helpers.environment import RECIPE, WorkflowEnv
from tests.helpers.patch_scenarios import BETA, _approve_two, _branch


@pytest.mark.case(id="SCHED-STOP-ON-REBASE-CONFLICT")
def test_rebase_conflict_with_main_stops_the_run(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """A pending patch conflicting with merged work needs manual resolution."""
    _approve_two(workflow)
    assert workflow.run("patch") == 0
    beta_head = workflow.git.remote_head(_branch(BETA))
    workflow.merge_pull_request("PR-1")
    workflow.git.advance_remote("main", {f"patches/{BETA}.patch": "conflicting\n"})

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.branches() == []
    assert workflow.git.remote_head(_branch(BETA)) == beta_head


@pytest.mark.case(id="SCHED-PRESERVE-CONCURRENT-BRANCH-CHANGE")
def test_pending_branch_changed_by_someone_else_is_not_rebased(
    workflow: WorkflowEnv,
) -> None:
    """A concurrently updated remote branch is protected by the lease check."""
    _approve_two(workflow)
    assert workflow.run("patch") == 0
    workflow.merge_pull_request("PR-1")
    foreign_head = workflow.git.advance_remote(_branch(BETA), {"fix.txt": "manual"})

    assert workflow.run("patch") == 1

    assert workflow.git.remote_head(_branch(BETA)) == foreign_head
    assert workflow.pull_requests.branches() == []


@pytest.mark.case(id="SCHED-STOP-ON-REJECTED-FORCE-PUSH")
def test_rejected_force_push_after_rebase_stops_the_run(
    workflow: WorkflowEnv,
) -> None:
    """A lost push race while publishing the rebased branch fails the run."""
    _approve_two(workflow)
    assert workflow.run("patch") == 0
    workflow.merge_pull_request("PR-1")
    workflow.git.fail("push_branch", _branch(BETA))

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.branches() == []


@pytest.mark.case(id="SCHED-REQUIRE-REMOTE-PATCH-BRANCH")
def test_local_only_patch_branch_requires_manual_resolution(
    workflow: WorkflowEnv,
) -> None:
    """Unpublished leftovers are neither reused nor overwritten."""
    workflow.seed_record()
    git, root = workflow.git, workflow.workspace
    assert git.create_branch(root, _branch(RECIPE), "main")
    (root / "leftover.txt").write_text("unpushed", encoding="utf-8")
    assert git.commit(root, "Unpushed work", all_changes=True)
    assert git.checkout_branch(root, "main")

    assert workflow.run("patch") == 1

    assert workflow.code_patcher.patched == []
    assert workflow.git.pushed(workflow.workspace) == set()


@pytest.mark.case(id="SCHED-REJECT-CORRUPT-ORDER-STATE")
def test_corrupt_patch_order_state_fails_the_run(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """Unreadable workflow state is reported instead of guessed."""
    workflow.seed_record()
    workflow.state_dir.mkdir(parents=True, exist_ok=True)
    (workflow.state_dir / patch_order_filename).write_text("{", encoding="utf-8")

    assert workflow.run("patch") == 1

    assert workflow.code_patcher.patched == []


@pytest.mark.case(id="SCHED-SKIP-LEGACY-ORDER-ENTRIES")
def test_legacy_patch_order_entries_are_skipped(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """State from an older version is left for manual resolution."""
    workflow.seed_record()
    workflow.state_dir.mkdir(parents=True, exist_ok=True)
    (workflow.state_dir / patch_order_filename).write_text(
        json.dumps([{"task": RECIPE, "branch": _branch(RECIPE)}]), encoding="utf-8"
    )

    assert workflow.run("patch") == 0

    assert workflow.code_patcher.patched == []
    assert workflow.pull_requests.created == []
