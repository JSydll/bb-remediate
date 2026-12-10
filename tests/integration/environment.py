"""Isolated workflow environment shared by the CLI integration tests."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
from fakes import (
    FakeAssessmentAgent,
    FakeBitbake,
    FakeCodePatcher,
    FakeGit,
    FakePullRequestBackend,
)


@dataclass
class WorkflowEnv:
    """Handles to the files and fakes of one integration scenario.

    Attributes:
        config_path: Workflow YAML passed to the CLI.
        workspace: Integration workspace root (the only workspace).
        records_dir: Directory holding remediation records.
        state_dir: Workflow state directory (``patch-order.json``).
        git: Fake Git client.
        pull_requests: Fake pull-request backend.
        bitbake: Fake BitBake adapter.
        assessor: Fake assessment agent.
        code_patcher: Fake code patcher.
    """

    config_path: Path
    workspace: Path
    records_dir: Path
    state_dir: Path
    git: FakeGit
    pull_requests: FakePullRequestBackend
    bitbake: FakeBitbake
    assessor: FakeAssessmentAgent
    code_patcher: FakeCodePatcher

    def run(self, command: str) -> int:
        """Run ``bb-remediate <command>`` with the scenario's config."""
        raise NotImplementedError

    def seed_record(self, status: str = "affected") -> Path:
        """Write a package record for the SBOM finding and return its path."""
        raise NotImplementedError


def create_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WorkflowEnv:
    """Create config, SBOM and fakes under ``tmp_path`` and wire them into the CLI."""
    raise NotImplementedError
