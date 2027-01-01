"""Prevent unapproved fallback for disabled or exhausted patch strategies."""

import pytest

from tests.helpers.environment import WorkflowEnv


@pytest.mark.case(id="STRATEGY-REJECT-UNAVAILABLE-OR-EXHAUSTED")
@pytest.mark.parametrize("condition", ["disabled", "exhausted"])
def test_unavailable_strategy_does_not_run_unapproved_fallback(
    workflow: WorkflowEnv, caplog: pytest.LogCaptureFixture, condition: str
) -> None:
    """Failure without an enabled successor cannot publish a patch or proposal."""
    if condition == "disabled":
        workflow.seed_record(strategy="upstream_patch_backport")
        workflow.configure(patching={"strategies": []})
    else:
        workflow.seed_record(strategy="custom_patch")
        workflow.code_patcher.result = False

    assert workflow.run("patch") == 1

    assert workflow.pull_requests.created == []
    assert workflow.git.pushed(workflow.workspace) == set()
    assert workflow.bitbake.builds == []
    if condition == "disabled":
        assert workflow.code_patcher.patched == []
        assert "Disabled patch strategies" in caplog.text
    else:
        assert len(workflow.code_patcher.patched) == 1
        assert "custom_patch patching failed" in caplog.text


@pytest.mark.known_gap
@pytest.mark.case(id="STRATEGY-REJECT-UNAVAILABLE-OR-EXHAUSTED")
def test_exhausted_strategy_reports_manual_resolution(
    workflow: WorkflowEnv, caplog: pytest.LogCaptureFixture
) -> None:
    """Explain that a failed terminal strategy requires manual resolution."""
    workflow.seed_record(strategy="custom_patch")
    workflow.code_patcher.result = False

    assert workflow.run("patch") == 1

    assert "manual resolution" in caplog.text.lower()
