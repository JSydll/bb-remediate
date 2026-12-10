"""Package workflow scenarios driven through ``bb_remediate.cli.main``."""

import pytest
from environment import WorkflowEnv

pytestmark = pytest.mark.skip(reason="integration test infrastructure in progress")


def test_assess_publishes_record_and_pull_request(workflow: WorkflowEnv) -> None:
    """``assess`` persists a record and opens one assessment pull request."""


def test_patch_publishes_branch_and_pull_request(workflow: WorkflowEnv) -> None:
    """``patch`` patches a seeded record, builds staging and opens a PR."""


def test_patch_stops_when_staging_build_fails(workflow: WorkflowEnv) -> None:
    """A failing staging build returns 1 and opens no patch pull request."""
