"""Isolated workflow environment shared by the CLI integration tests."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock, create_autospec

import pytest
import yaml
from fakes import (
    FakeAssessmentAgent,
    FakeBitbake,
    FakeCodePatcher,
    FakeGit,
    FakePullRequestBackend,
    FakeUpstreamPatcher,
)

from bb_remediate import cli
from bb_remediate.adapters.agents import AgentCLI
from bb_remediate.adapters.bitbake_devtool import BitbakeDevtool

TEST_DATA = Path(__file__).parent / "test_data"
LAYER = "core"
RECIPE = "demo"
VERSION = "1.2"
VULNERABILITY = "CVE-2025-0001"
IMAGE = "product-image"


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
        agent_cli: Autospecced agent to check calls against.
        devtool: Autospecced devtool adapter to check calls against.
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
    agent_cli: Mock
    devtool: Mock

    def run(self, command: str) -> int:
        """Run ``bb-remediate <command>`` with the scenario's config."""
        return cli.main([command, "--config", str(self.config_path)])

    def seed_record(self, status: str = "affected") -> Path:
        """Write a package record for the SBOM finding and return its path."""
        payload = yaml.safe_load(
            (TEST_DATA / "package-record.yaml").read_text(encoding="utf-8")
        )
        payload["assessment_status"] = status
        path = self.records_dir / (
            f"{payload['recipe']}-{payload['vulnerability_id']}.yaml"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(payload), encoding="utf-8")
        return path


def create_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> WorkflowEnv:
    """Create config, SBOM and fakes under ``tmp_path`` and wire them into the CLI.

    The CLI's imported collaborator names are replaced; everything else in the
    composition root stays real.
    """
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    shutil.copyfile(TEST_DATA / "sbom.spdx.json", tmp_path / "sbom.spdx.json")
    config_path = tmp_path / "workflow.yaml"
    shutil.copyfile(TEST_DATA / "workflow.yaml", config_path)
    git = FakeGit()
    env = WorkflowEnv(
        config_path=config_path,
        workspace=workspace,
        records_dir=workspace / "remediation-records",
        state_dir=tmp_path / "state",
        git=git,
        pull_requests=FakePullRequestBackend(),
        bitbake=FakeBitbake(),
        assessor=FakeAssessmentAgent(),
        code_patcher=FakeCodePatcher(git),
        agent_cli=create_autospec(AgentCLI, instance=True),
        devtool=create_autospec(BitbakeDevtool, instance=True),
    )
    upstream_patcher = FakeUpstreamPatcher()
    monkeypatch.setattr(cli, "GitClient", lambda: env.git)
    monkeypatch.setattr(cli, "Bitbake", lambda: env.bitbake)
    monkeypatch.setattr(cli, "BitbakeDevtool", lambda: env.devtool)
    monkeypatch.setattr(cli, "create_agent_cli", lambda config: env.agent_cli)
    monkeypatch.setattr(cli, "create_pullrequest_backend", lambda c: env.pull_requests)
    monkeypatch.setattr(cli, "VulnScoutAgent", lambda config: env.assessor)
    monkeypatch.setattr(cli, "OpenEmbeddedPatcher", lambda config: upstream_patcher)
    monkeypatch.setattr(cli, "CodePatcher", lambda *args, **kwargs: env.code_patcher)
    return env
