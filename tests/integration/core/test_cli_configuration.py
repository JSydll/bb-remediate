"""Reject invalid workflow configuration before invoking collaborators."""

import pytest

from tests.helpers.environment import WorkflowEnv


@pytest.mark.case(id="CLI-INVALID-WORKFLOW-CONFIG")
def test_assess_fails_on_invalid_workflow_config(workflow: WorkflowEnv) -> None:
    """A schema violation fails before any collaborator is used."""
    workflow.configure(max_workers=0)

    assert workflow.run("assess") == 1

    assert workflow.assessor.assessed == []
