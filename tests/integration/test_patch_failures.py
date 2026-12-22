"""Failure and resume scenarios of the ``patch`` command seen in project CI."""

import json

import pytest
from environment import RECIPE, WorkflowEnv

PATCH_PREFIX = "bb-remediate/patch/"
ALPHA, BETA = "alpha", "beta"


def _approve_two(workflow: WorkflowEnv) -> None:
    workflow.write_sbom({ALPHA: ("1.0", ["CVE-1"]), BETA: ("1.0", ["CVE-2"])})
    workflow.seed_record(recipe=ALPHA, vulnerability="CVE-1", version="1.0")
    workflow.seed_record(
        recipe=BETA, vulnerability="CVE-2", version="1.0", severity="MEDIUM"
    )


def _branch(recipe: str) -> str:
    return f"{PATCH_PREFIX}{recipe}"


@pytest.mark.case(id="PATCH-NO-APPROVED-RECORDS")
def test_patch_without_approved_records_does_nothing(
    workflow: WorkflowEnv,
) -> None:
    """Findings without a merged record are not patched."""
    assert workflow.run("patch") == 0

    assert workflow.code_patcher.patched == []
    assert workflow.bitbake.builds == []
    assert workflow.pull_requests.created == []


@pytest.mark.case(id="PATCH-RECOVER-PR-CREATION")
def test_pull_request_failure_is_recovered_without_repatching(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """A transient PR API failure leaves a pushed branch that the next run opens."""
    workflow.seed_record()
    workflow.pull_requests.creation_failures = 1
    assert workflow.run("patch") == 1
    assert workflow.pull_requests.created == []
    assert workflow.git.pushed(workflow.workspace) == {_branch(RECIPE)}

    assert workflow.run("patch") == 0

    assert len(workflow.code_patcher.patched) == 1
    assert workflow.pull_requests.branches() == [_branch(RECIPE)]


@pytest.mark.case(id="PATCH-CODE-PATCHER-FAILURE")
def test_failing_code_patch_publishes_nothing_and_blocks_later_runs(
    workflow: WorkflowEnv,
) -> None:
    """A patcher failure keeps its work uncommitted for diagnosis.

    The retained changes make the workspace dirty, so later runs refuse to
    start until it is cleaned manually (open question in the roadmap).
    """
    workflow.seed_record()
    workflow.code_patcher.result = False

    assert workflow.run("patch") == 1

    assert workflow.git.pushed(workflow.workspace) == set()
    assert not [
        pr for pr in workflow.pull_requests.created if "patch" in pr.source_branch
    ]
    assert workflow.bitbake.builds == []
    assert not workflow.git.is_clean(workflow.workspace)

    assert workflow.run("patch") == 1
    assert len(workflow.code_patcher.patched) == 1


@pytest.mark.case(id="PATCH-KEEP-FIRST-PR-ON-LATER-BUILD-FAILURE")
def test_failing_second_staging_build_keeps_the_first_pull_request(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """The earlier verified patch is proposed, the failing one stays unproposed."""
    _approve_two(workflow)
    workflow.bitbake.build_results = [True, False]

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.branches() == [_branch(ALPHA)]
    assert workflow.git.pushed(workflow.workspace) == {_branch(ALPHA), _branch(BETA)}
    statuses = {
        entry["task"]: entry["status"]
        for entry in workflow.patch_order(patch_order_filename)
    }
    assert statuses == {ALPHA: "open", BETA: "pending"}


@pytest.mark.case(id="PATCH-RETRY-STAGING-BUILD")
def test_staging_build_failure_is_retried_on_the_next_run(
    workflow: WorkflowEnv,
) -> None:
    """A pushed but unverified branch is rebuilt, not re-patched, on rerun."""
    workflow.seed_record()
    workflow.bitbake.build_result = False
    assert workflow.run("patch") == 1

    workflow.bitbake.build_result = True
    assert workflow.run("patch") == 0

    assert len(workflow.code_patcher.patched) == 1
    assert workflow.pull_requests.branches() == [_branch(RECIPE)]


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


@pytest.mark.case(id="PATCH-BLOCK-STALE-RECORD")
def test_record_changed_on_main_after_branch_creation_blocks_the_patch(
    workflow: WorkflowEnv,
) -> None:
    """A re-approved record invalidates a pending branch built from the old one."""
    _approve_two(workflow)
    assert workflow.run("patch") == 0
    workflow.merge_pull_request("PR-1")
    workflow.seed_record(
        recipe=BETA, vulnerability="CVE-2", version="1.0", severity="CRITICAL"
    )

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.branches() == []


@pytest.mark.case(id="PATCH-REMOTE-UNAVAILABLE")
def test_patch_fails_when_main_cannot_be_fetched(workflow: WorkflowEnv) -> None:
    """An unreachable remote aborts before any patching."""
    workflow.seed_record()
    workflow.git.fail("fetch_ref", "main", times=10)

    assert workflow.run("patch") == 1

    assert workflow.code_patcher.patched == []
    assert workflow.pull_requests.created == []


@pytest.mark.case(id="PATCH-DIRTY-WORKSPACE")
def test_patch_refuses_a_dirty_workspace(workflow: WorkflowEnv) -> None:
    """Uncommitted local changes are never overwritten."""
    workflow.seed_record()
    (workflow.workspace / "wip.txt").write_text("wip", encoding="utf-8")

    assert workflow.run("patch") == 1

    assert workflow.code_patcher.patched == []


@pytest.mark.case(id="SCHED-REQUIRE-REMOTE-PATCH-BRANCH")
def test_local_only_patch_branch_requires_manual_resolution(
    workflow: WorkflowEnv,
) -> None:
    """Unpublished leftovers are neither reused nor overwritten."""
    workflow.seed_record()
    git, root = workflow.git, workflow.workspace
    assert git.create_branch(root, _branch(RECIPE), "main")
    (root / "leftover.txt").write_text("unpushed", encoding="utf-8")
    assert git.commit_all(root, "Unpushed work")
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
