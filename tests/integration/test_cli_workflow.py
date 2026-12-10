"""Package workflow scenarios driven through ``bb_remediate.cli.main``."""

import yaml
from environment import RECIPE, VULNERABILITY, WorkflowEnv

from bb_remediate.assessment.remediation_records import package_record_from_payload

REMEDIATION_RECORD_DIR = "remediation-records"
ASSESSMENT_BRANCH_PREFIX = "bb-remediate/assessment/"


def _assert_no_patching_or_build(workflow: WorkflowEnv) -> None:
    assert workflow.code_patcher.patched == []
    assert workflow.bitbake.builds == []
    assert workflow.agent_cli.mock_calls == []
    assert workflow.devtool.mock_calls == []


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
    assert payload["source_path"] == f"{REMEDIATION_RECORD_DIR}/{record_path.name}"

    (pull_request,) = workflow.pull_requests.created
    assert pull_request.source_branch == f"{ASSESSMENT_BRANCH_PREFIX}{RECIPE}"
    assert pull_request.target_branch == "main"
    assert pull_request.title == f"Assessment proposal for {RECIPE}"
    assert VULNERABILITY in pull_request.body

    git = workflow.git
    assert git.events.index(("create_branch", pull_request.source_branch, "main")) < (
        git.events.index(("push_branch", pull_request.source_branch))
    )
    assert pull_request.source_branch in git.pushed(workflow.workspace)
    _assert_no_patching_or_build(workflow)
