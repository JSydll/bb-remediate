"""Publish and validate approved patches through the CLI.

Exercise failure handling, retries, and protection against stale or unsafe work.
"""

import json

import pytest

from tests.helpers.environment import IMAGE, RECIPE, VULNERABILITY, WorkflowEnv
from tests.helpers.patch_scenarios import ALPHA, BETA, _approve_two, _branch

DEFAULT_STAGING_BRANCH = "bb-remediate/staging"


@pytest.mark.case(id="PATCH-PUBLISH-APPROVED-RECORD")
def test_patch_publishes_branch_and_pull_request(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """``patch`` patches a seeded record, builds staging and opens a PR."""
    workflow.seed_record()

    assert workflow.run("patch") == 0

    ((task, patch_workspace),) = workflow.code_patcher.patched
    assert task.name == RECIPE
    assert list(task.records) == [VULNERABILITY]
    assert task.records[VULNERABILITY].strategy == "custom_patch"
    assert (patch_workspace.root / "patches" / f"{RECIPE}.patch").is_file()
    branch = task.feature_branch
    assert branch is not None

    head = workflow.git.remote_head(branch)
    events = workflow.git.events
    order = [
        events.index(("synchronize_branch", DEFAULT_STAGING_BRANCH, "origin/main")),
        events.index(("create_branch", branch, "origin/main")),
        events.index(("push_branch", branch)),
        events.index(("merge_branch", head)),
    ]
    assert order == sorted(order)
    assert workflow.git.pushed(workflow.workspace) == {branch}

    ((build_workspace, image),) = workflow.bitbake.builds
    assert build_workspace.root == workflow.workspace.resolve()
    assert image == IMAGE

    patch_order = json.loads(
        (workflow.state_dir / patch_order_filename).read_text(encoding="utf-8")
    )
    assert patch_order == [
        {
            "sequence": 1,
            "task": RECIPE,
            "branch": branch,
            "status": "open",
            "feature_head": head,
            "pull_request": "PR-1",
        }
    ]

    (pull_request,) = workflow.pull_requests.created
    assert pull_request.source_branch == branch
    assert pull_request.target_branch == "main"
    assert RECIPE in pull_request.title
    assert RECIPE in pull_request.body
    assert VULNERABILITY in pull_request.body
    assert workflow.assessor.assessed == []
    assert workflow.agent_cli.mock_calls == []


@pytest.mark.case(id="PATCH-REJECT-STAGING-BUILD")
def test_patch_stops_when_staging_build_fails(
    workflow: WorkflowEnv, patch_order_filename: str
) -> None:
    """A failing staging build returns 1 and opens no patch pull request.

    Branch publication, staging collection and the patch order are not rolled
    back; they happen before the build gate.
    """
    workflow.seed_record()
    workflow.bitbake.build_result = False

    assert workflow.run("patch") == 1

    ((task, _),) = workflow.code_patcher.patched
    branch = task.feature_branch
    assert workflow.pull_requests.created == []
    assert len(workflow.bitbake.builds) == 1
    head = workflow.git.remote_head(branch)
    assert workflow.git.pushed(workflow.workspace) == {branch}
    assert ("merge_branch", head) in workflow.git.events
    patch_order = json.loads(
        (workflow.state_dir / patch_order_filename).read_text(encoding="utf-8")
    )
    assert patch_order == [
        {
            "sequence": 1,
            "task": RECIPE,
            "branch": branch,
            "status": "pending",
            "feature_head": head,
        }
    ]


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
