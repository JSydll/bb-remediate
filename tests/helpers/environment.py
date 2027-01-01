"""Isolated workflow environment shared by the CLI integration tests."""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import Mock, create_autospec

import pytest
import yaml

from bb_remediate import cli
from bb_remediate.adapters.agents import AgentCLI
from bb_remediate.adapters.bitbake.devtool import Devtool
from tests.helpers.fake_assessment_agent import FakeAssessmentAgent
from tests.helpers.fake_bitbake import FakeBitbake
from tests.helpers.fake_code_patcher import FakeCodePatcher
from tests.helpers.fake_git import FakeGit
from tests.helpers.fake_pull_request_backend import FakePullRequestBackend
from tests.helpers.fake_upstream_patcher import FakeUpstreamPatcher

TEST_DATA = Path(__file__).parent.parent / "integration" / "test_data"
LAYER = "core"
RECIPE = "demo"
VERSION = "1.2"
VULNERABILITY = "CVE-2025-0001"
IMAGE = "product-image"
RECORDS_DIR = "remediation-records"


@dataclass
class WorkflowEnv:
    """Handles to the files and fakes of one integration scenario.

    Attributes:
        config_path: Workflow YAML passed to the CLI.
        workspace: Integration workspace root (the first workspace).
        records_dir: Directory holding remediation records in the workspace.
        state_dir: Workflow state directory.
        git: Fake Git client with a shared ``origin``.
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

    def configure(self, **changes: Any) -> None:
        """Override keys of the workflow YAML before the next run."""
        payload = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        payload.update(changes)
        self.config_path.write_text(yaml.safe_dump(payload), encoding="utf-8")

    def write_sbom(self, findings: dict[str, tuple[str, list[str]]]) -> None:
        """Replace the SBOM.

        Args:
            findings: Recipe mapped to its version and vulnerability IDs.
        """
        self.config_path.with_name("sbom.spdx.json").write_text(
            json.dumps(_sbom(findings), indent=2), encoding="utf-8"
        )

    def seed_record(
        self,
        status: str = "affected",
        *,
        recipe: str = RECIPE,
        vulnerability: str = VULNERABILITY,
        version: str = VERSION,
        severity: str = "HIGH",
        strategy: str = "custom_patch",
    ) -> str:
        """Commit an approved package record to ``origin/main``.

        Returns:
            The repository-relative path of the record.
        """
        payload = yaml.safe_load(
            (TEST_DATA / "package-record.yaml").read_text(encoding="utf-8")
        )
        payload.update(
            assessment_status=status,
            recipe=recipe,
            vulnerability_id=vulnerability,
            current_version=version,
            severity=severity,
            strategy=strategy,
        )
        path = f"{RECORDS_DIR}/{recipe}-{vulnerability}.yaml"
        self.git.advance_remote(
            self.git.main_branch, {path: yaml.safe_dump(payload)}, f"Approve {recipe}"
        )
        return path

    def merge_pull_request(self, identifier: str) -> None:
        """Merge a pull request, as a reviewer would."""
        self.pull_requests.merge(identifier)

    def patch_order(self, filename: str) -> list[dict[str, Any]]:
        """Return the persisted patch-order state."""
        return json.loads((self.state_dir / filename).read_text(encoding="utf-8"))


def _sbom(findings: dict[str, tuple[str, list[str]]]) -> dict[str, Any]:
    graph: list[dict[str, Any]] = [
        {
            "type": "CreationInfo",
            "@id": "_:ci",
            "created": "2026-01-01T00:00:00Z",
            "createdBy": ["https://example.com/tool"],
            "specVersion": "3.0.1",
        }
    ]
    for recipe, (version, vulnerabilities) in findings.items():
        package = f"https://example.com/package/{recipe}"
        graph.append(
            {
                "type": "software_Package",
                "spdxId": package,
                "creationInfo": "_:ci",
                "name": recipe,
                "software_packageUrl": f"pkg:yocto/{LAYER}/{recipe}@{version}",
                "software_packageVersion": version,
            }
        )
        targets = []
        for vulnerability in vulnerabilities:
            target = f"https://example.com/vulnerability/{vulnerability}"
            targets.append(target)
            graph.append(
                {
                    "type": "security_Vulnerability",
                    "spdxId": target,
                    "creationInfo": "_:ci",
                    "externalIdentifier": [
                        {
                            "type": "ExternalIdentifier",
                            "externalIdentifierType": "cve",
                            "identifier": vulnerability,
                        }
                    ],
                }
            )
        graph.append(
            {
                "type": "Relationship",
                "spdxId": f"https://example.com/relationship/{recipe}",
                "creationInfo": "_:ci",
                "from": package,
                "relationshipType": "hasAssociatedVulnerability",
                "to": targets,
            }
        )
    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": graph,
    }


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
        records_dir=workspace / RECORDS_DIR,
        state_dir=tmp_path / "state",
        git=git,
        pull_requests=FakePullRequestBackend(git),
        bitbake=FakeBitbake(git=git),
        assessor=FakeAssessmentAgent(),
        code_patcher=FakeCodePatcher(),
        agent_cli=create_autospec(AgentCLI, instance=True),
        devtool=create_autospec(Devtool, instance=True),
    )
    upstream_patcher = FakeUpstreamPatcher()
    monkeypatch.setattr(cli, "GitClient", lambda _config: env.git)
    monkeypatch.setattr(cli, "Bitbake", lambda: env.bitbake)
    monkeypatch.setattr(cli, "Devtool", lambda: env.devtool)
    monkeypatch.setattr(cli, "create_agent_cli", lambda config: env.agent_cli)
    monkeypatch.setattr(cli, "create_pullrequest_backend", lambda c: env.pull_requests)
    monkeypatch.setattr(cli, "VulnScoutAgent", lambda config: env.assessor)
    monkeypatch.setattr(
        cli,
        "OpenEmbeddedPatcher",
        lambda config, trust=True: upstream_patcher,
    )
    monkeypatch.setattr(cli, "CodePatcher", lambda *args, **kwargs: env.code_patcher)
    return env
