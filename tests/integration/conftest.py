"""Fixtures for the integration tests."""

from pathlib import Path

import pytest
from environment import WorkflowEnv, create_environment


@pytest.fixture
def workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WorkflowEnv:
    """Provide an isolated workflow environment wired into the CLI."""
    return create_environment(tmp_path, monkeypatch)
