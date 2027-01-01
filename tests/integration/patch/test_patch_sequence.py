"""Order patch PRs by priority and advance safely after review or reruns."""

import pytest

from tests.helpers.environment import WorkflowEnv

PATCH_PREFIX = "bb-remediate/patch/"
ALPHA, BETA, GAMMA = "alpha", "beta", "gamma"


def _approve(workflow: WorkflowEnv, **severities: str) -> None:
    """Approve one finding per recipe and list them all in the SBOM."""
    workflow.write_sbom(
        {
            recipe: ("1.0", [f"CVE-{index}"])
            for index, recipe in enumerate(severities, 1)
        }
    )
    for index, (recipe, severity) in enumerate(severities.items(), 1):
        workflow.seed_record(
            recipe=recipe,
            vulnerability=f"CVE-{index}",
            version="1.0",
            severity=severity,
        )


def _patch_branch(recipe: str) -> str:
    return f"{PATCH_PREFIX}{recipe}"


def _statuses(workflow: WorkflowEnv, filename: str) -> dict[str, str]:
    return {entry["task"]: entry["status"] for entry in workflow.patch_order(filename)}


@pytest.mark.case(id="SCHED-OPEN-FIRST-PR")
def test_only_the_highest_priority_patch_opens_a_pull_request(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """All branches are pushed; the lower-priority one stays pending."""
    _approve(workflow, beta="MEDIUM", alpha="HIGH")

    assert workflow.run("patch") == 0

    assert workflow.git.pushed(workflow.workspace) == {
        _patch_branch(ALPHA),
        _patch_branch(BETA),
    }
    assert workflow.pull_requests.branches() == [_patch_branch(ALPHA)]
    assert _statuses(workflow, patch_order_filename) == {
        ALPHA: "open",
        BETA: "pending",
    }
    assert [task.name for task, _ in workflow.code_patcher.patched] == [ALPHA, BETA]
    first_build, second_build = workflow.bitbake.built_heads
    assert set(workflow.git.tree_at(first_build)) >= {"patches/alpha.patch"}
    assert "patches/beta.patch" not in workflow.git.tree_at(first_build)
    assert set(workflow.git.tree_at(second_build)) >= {
        "patches/alpha.patch",
        "patches/beta.patch",
    }


@pytest.mark.case(id="SCHED-OPEN-PR-RERUN")
def test_rerun_with_open_pull_request_changes_nothing(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """A repeated CI run neither re-patches nor opens further pull requests."""
    _approve(workflow, alpha="HIGH", beta="MEDIUM")
    assert workflow.run("patch") == 0
    before = workflow.patch_order(patch_order_filename)

    assert workflow.run("patch") == 0

    assert len(workflow.code_patcher.patched) == 2
    assert len(workflow.pull_requests.created) == 1
    assert workflow.patch_order(patch_order_filename) == before


@pytest.mark.case(id="SCHED-ADVANCE-AFTER-MERGE")
def test_next_pull_request_opens_after_merge_on_a_rebased_branch(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """Merging the open PR lets the next run rebase, retest and open the next."""
    _approve(workflow, alpha="HIGH", beta="MEDIUM")
    assert workflow.run("patch") == 0
    workflow.merge_pull_request("PR-1")
    builds_before = len(workflow.bitbake.builds)
    old_beta_head = workflow.git.remote_head(_patch_branch(BETA))

    assert workflow.run("patch") == 0

    assert workflow.pull_requests.branches() == [_patch_branch(BETA)]
    assert len(workflow.code_patcher.patched) == 2
    assert len(workflow.bitbake.builds) > builds_before
    new_beta_head = workflow.git.remote_head(_patch_branch(BETA))
    assert new_beta_head != old_beta_head
    assert ("rebase_branch", "origin/main") in workflow.git.events
    assert "patches/alpha.patch" in workflow.git.tree_at(new_beta_head)
    assert workflow.bitbake.built_heads[-1] != workflow.bitbake.built_heads[0]
    assert _statuses(workflow, patch_order_filename) == {
        ALPHA: "merged",
        BETA: "open",
    }


@pytest.mark.case(id="SCHED-SKIP-CLOSED-PR")
def test_closed_pull_request_is_skipped_and_the_next_one_opens(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """A rejected patch is not retried; the following patch proceeds."""
    _approve(workflow, alpha="HIGH", beta="MEDIUM")
    assert workflow.run("patch") == 0
    workflow.pull_requests.close("PR-1")

    assert workflow.run("patch") == 0

    assert workflow.pull_requests.branches() == [_patch_branch(BETA)]
    assert _statuses(workflow, patch_order_filename) == {
        ALPHA: "skipped",
        BETA: "open",
    }
    assert len(workflow.code_patcher.patched) == 2


@pytest.mark.case(id="SCHED-PRIORITIZE-NEW-WORK")
def test_new_higher_priority_patch_goes_ahead_of_pending_work(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """Newly approved critical work waits for the open PR, then precedes pending."""
    _approve(workflow, alpha="HIGH", beta="MEDIUM")
    assert workflow.run("patch") == 0
    _approve(workflow, alpha="HIGH", beta="MEDIUM", gamma="CRITICAL")

    assert workflow.run("patch") == 0
    assert workflow.pull_requests.branches() == [_patch_branch(ALPHA)]
    assert _patch_branch(GAMMA) in workflow.git.pushed(workflow.workspace)

    workflow.merge_pull_request("PR-1")
    assert workflow.run("patch") == 0

    assert workflow.pull_requests.branches() == [_patch_branch(GAMMA)]
    assert _statuses(workflow, patch_order_filename)[BETA] == "pending"
