"""Run assessment and patching together while respecting record approval."""

import pytest

from tests.helpers.environment import RECIPE, WorkflowEnv


@pytest.mark.case(id="CLI-RUN-ASSESS-ONLY")
def test_run_assesses_then_patches_only_after_approval(
    workflow: WorkflowEnv,
) -> None:
    """``run`` publishes the assessment first and does not patch unreviewed work."""
    assert workflow.run("run") == 0

    assert len(workflow.assessor.assessed) == 1
    assert workflow.code_patcher.patched == []
    assert len(workflow.pull_requests.created) == 1


@pytest.mark.case(id="CLI-RUN-APPROVED-RECORD")
def test_run_patches_approved_records(workflow: WorkflowEnv) -> None:
    """With an approved record on main, ``run`` opens the patch pull request."""
    workflow.seed_record()

    assert workflow.run("run") == 0

    assert len(workflow.code_patcher.patched) == 1
    assert workflow.pull_requests.branches() == [f"bb-remediate/patch/{RECIPE}"]
