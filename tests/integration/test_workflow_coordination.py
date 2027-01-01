"""Block patching while assessment review is open and resume after merge."""

import pytest

from tests.helpers.environment import RECIPE, WorkflowEnv

CVE_APPROVED = "CVE-2025-0001"
CVE_NEW = "CVE-2025-0002"


def _approve_and_add_new_finding(workflow: WorkflowEnv) -> None:
    workflow.seed_record(vulnerability=CVE_APPROVED)
    workflow.write_sbom({RECIPE: ("1.2", [CVE_APPROVED, CVE_NEW])})


@pytest.mark.case(id="COORD-PENDING-ASSESSMENT-BLOCKS-PATCH")
def test_open_assessment_blocks_patching_of_the_same_recipe(
    workflow: WorkflowEnv,
) -> None:
    """A recipe is not patched while a review of its findings is pending."""
    _approve_and_add_new_finding(workflow)
    assert workflow.run("assess") == 0
    assert len(workflow.pull_requests.created) == 1

    assert workflow.run("patch") == 0

    assert workflow.code_patcher.patched == []
    assert len(workflow.pull_requests.created) == 1


@pytest.mark.case(id="COORD-MERGED-ASSESSMENT-RESUMES-PATCH")
def test_patching_resumes_once_the_assessment_is_merged(
    workflow: WorkflowEnv,
) -> None:
    """After review, the recipe is patched for all approved findings."""
    _approve_and_add_new_finding(workflow)
    assert workflow.run("assess") == 0
    assessment = workflow.pull_requests.created[0]
    workflow.merge_pull_request(assessment.identifier)
    workflow.seed_record(vulnerability=CVE_NEW)

    assert workflow.run("patch") == 0

    assert len(workflow.code_patcher.patched) == 1
    assert len(workflow.pull_requests.created) == 2
