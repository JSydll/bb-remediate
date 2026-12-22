"""Package workflow scenarios driven through ``bb_remediate.cli.main``."""

import json

import pytest
import yaml
from environment import IMAGE, RECIPE, VULNERABILITY, WorkflowEnv

from bb_remediate.assessment.remediation_records import package_record_from_payload

ASSESSMENT_BRANCH_PREFIX = "bb-remediate/assessment/"
DEFAULT_STAGING_BRANCH = "bb-remediate/staging"


def _assert_no_patching_or_build(workflow: WorkflowEnv) -> None:
    assert workflow.code_patcher.patched == []
    assert workflow.bitbake.builds == []
    assert workflow.agent_cli.mock_calls == []
    assert workflow.devtool.mock_calls == []


@pytest.mark.case(id="ASSESS-PUBLISH-FINDING")
def test_assess_publishes_record_and_pull_request(workflow: WorkflowEnv) -> None:
    """``assess`` persists a record and opens one assessment pull request."""
    assert workflow.run("assess") == 0

    assert [task.name for task in workflow.assessor.assessed] == [RECIPE]
    assert list(workflow.assessor.assessed[0].records) == [VULNERABILITY]

    record_path = workflow.records_dir / f"{RECIPE}-{VULNERABILITY}.yaml"
    payload = yaml.safe_load(record_path.read_text(encoding="utf-8"))
    record = package_record_from_payload(payload, record_path)
    assert record.assessment_status == "affected"
    assert record.strategy == "custom_patch"
    assert "source_path" not in payload

    (pull_request,) = workflow.pull_requests.created
    assert pull_request.source_branch == f"{ASSESSMENT_BRANCH_PREFIX}{RECIPE}"
    assert pull_request.target_branch == "main"
    assert pull_request.title == f"Assessment proposal for {RECIPE}"
    assert VULNERABILITY in pull_request.body

    git = workflow.git
    assert git.events.index(
        ("create_branch", pull_request.source_branch, "origin/main")
    ) < (git.events.index(("push_branch", pull_request.source_branch)))
    assert pull_request.source_branch in git.pushed(workflow.workspace)
    _assert_no_patching_or_build(workflow)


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
