"""Fixtures for the integration tests."""

from pathlib import Path

import pytest

from tests.helpers.environment import WorkflowEnv, create_environment
from tests.helpers.layer_revision import RevisionCase, create_revision_case


@pytest.fixture
def workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WorkflowEnv:
    """Provide an isolated workflow environment wired into the CLI."""
    return create_environment(tmp_path, monkeypatch)


@pytest.fixture
def revision_case(
    workflow: WorkflowEnv,
    monkeypatch: pytest.MonkeyPatch,
    request: pytest.FixtureRequest,
) -> RevisionCase:
    """Provide local product and layer repositories with a reviewed revision."""
    return create_revision_case(workflow, monkeypatch, request)
