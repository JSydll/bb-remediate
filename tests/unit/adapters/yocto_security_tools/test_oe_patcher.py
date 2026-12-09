import os
import subprocess
from pathlib import Path

import pytest

from bb_remediate.adapters.yocto_security_tools.oe_patcher import (
    CveAgent,
    CveMetadataExtractor,
    OpenEmbeddedPatcher,
)
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig
from bb_remediate.workspace import Workspace


def make_task() -> PackageRemediationTask:
    record = RemediationRecord(
        vulnerability_id="CVE-2025-1234",
        recipe="openssl",
        layer="meta-security",
        current_version="3.0.0",
        first_fixed_version="3.0.1",
        summary="A test vulnerability",
        affected_sources=[],
        recommendation_rationale="Upstream fix exists.",
        threat_model_context="",
        strategy="upstream_patch_backport",
        severity="HIGH",
    )
    return PackageRemediationTask(
        name="openssl",
        layer="meta-security",
        current_version="3.0.0",
        records={record.vulnerability_id: record},
    )


def make_config(tmp_path: Path, *, agent: AgentConfig | None = None) -> WorkflowConfig:
    return WorkflowConfig(
        image_name="product-image",
        workspace_roots=[tmp_path / "workspaces"],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.spdx.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        state_dir=tmp_path / "state",
        agent_config=agent
        or AgentConfig(
            provider="openai",
            model="test-model",
            credential_env="TEST_AI_KEY",
        ),
    )


def make_workspace(
    root: Path,
    *,
    state_dir: Path | None = None,
) -> Workspace:
    return Workspace(
        root=root,
        build_dir=root,
        state_dir=state_dir or root / "state",
        env=dict(os.environ),
    )


def test_metadata_extractor_uses_package_context_and_output_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    metadata_file = tmp_path / "cve-metadata.json"
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run", run
    )

    workspace = make_workspace(tmp_path)
    assert CveMetadataExtractor(metadata_file).extract(
        make_task(),
        "CVE-2025-1234",
        workspace,
    )
    command, kwargs = calls[0]
    assert command == [
        "cve-metadata-extractor",
        "--cve-id",
        "CVE-2025-1234",
        "--cve-component-name",
        "openssl",
        "--cve-component-version",
        "3.0.0",
        "--output",
        str(metadata_file),
    ]
    assert kwargs["cwd"] == tmp_path
    assert kwargs["env"]["PATH"]


def test_metadata_extractor_rejects_invalid_cve_before_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run",
        lambda *args, **kwargs: pytest.fail("invalid CVE must not run"),
    )

    with pytest.raises(ValueError, match="Invalid CVE identifier"):
        CveMetadataExtractor(tmp_path / "cve-metadata.json").extract(
            make_task(), "--help", make_workspace(tmp_path)
        )


def test_metadata_extractor_returns_false_on_command_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 2),
    )

    assert not CveMetadataExtractor(tmp_path / "cve-metadata.json").extract(
        make_task(), "CVE-2025-1234", make_workspace(tmp_path)
    )


def test_agent_configures_backend_and_never_puts_credential_in_arguments(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "test-secret"
    monkeypatch.setenv("TEST_AI_KEY", secret)
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run", run
    )
    agent = CveAgent(
        AgentConfig(
            provider="openai",
            model="test-model",
            base_url="https://models.example/v1",
            credential_env="TEST_AI_KEY",
        ),
        tmp_path / "cve-metadata.json",
        tmp_path / "meta-product",
        trust=True,
    )

    agent.verify_backend()
    assert agent.patch("CVE-2025-1234")

    verify_command, verify_kwargs = calls[0]
    assert verify_command == [
        "cve-agent",
        "--backend",
        "openai",
        "--verify-backend",
    ]
    assert verify_kwargs["env"]["CVE_AGENT_OPENAI_MODEL"] == "test-model"
    assert (
        verify_kwargs["env"]["CVE_AGENT_OPENAI_BASE_URL"] == "https://models.example/v1"
    )
    assert verify_kwargs["env"]["CVE_AGENT_OPENAI_API_KEY_ENV"] == "TEST_AI_KEY"
    assert verify_kwargs["env"]["TEST_AI_KEY"] == secret

    patch_command, _ = calls[1]
    assert patch_command == [
        "cve-agent",
        "--backend",
        "openai",
        "--cve-id",
        "CVE-2025-1234",
        "--cve-info",
        str(tmp_path / "cve-metadata.json"),
        "--model",
        "test-model",
        "--openai-base-url",
        "https://models.example/v1",
        "--meta-layer",
        str(tmp_path / "meta-product"),
        "--trust",
    ]
    assert secret not in patch_command


def test_agent_allows_keyless_loopback_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    calls: list[list[str]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run", run
    )
    agent = CveAgent(
        AgentConfig(
            provider="local", model="local-model", base_url="http://127.0.0.1:11434/v1"
        ),
        tmp_path / "metadata.json",
        tmp_path / "meta-product",
    )

    agent.verify_backend()

    assert calls == [["cve-agent", "--backend", "openai", "--verify-backend"]]


def test_agent_reports_backend_verification_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 14),
    )
    agent = CveAgent(
        AgentConfig(provider="openai", model="test-model"),
        tmp_path / "metadata.json",
        tmp_path / "meta-product",
    )

    with pytest.raises(RuntimeError, match="verification failed: exit 14"):
        agent.verify_backend()


def test_agent_returns_false_on_patch_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 4),
    )
    agent = CveAgent(
        AgentConfig(provider="openai", model="test-model"),
        tmp_path / "metadata.json",
        tmp_path / "meta-product",
    )

    assert not agent.patch("CVE-2025-1234")


def test_patcher_checks_environment_and_tools_before_backend_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BBPATH", raising=False)
    monkeypatch.setenv("TEST_AI_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.shutil.which",
        lambda executable, path=None: pytest.fail("tool lookup requires BBPATH first"),
    )
    monkeypatch.setenv("OPENAI_API_KEY", "test-secret")
    patcher = OpenEmbeddedPatcher(make_config(tmp_path))

    with pytest.raises(RuntimeError, match="BBPATH is unset"):
        patcher.setup(make_workspace(tmp_path))


def test_patcher_reports_missing_external_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BBPATH", "/yocto")
    monkeypatch.setenv("TEST_AI_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.shutil.which",
        lambda executable, path=None: (
            None if executable == "cve-corrector" else "/venv/bin/tool"
        ),
    )
    patcher = OpenEmbeddedPatcher(make_config(tmp_path))

    with pytest.raises(RuntimeError, match="cve-corrector"):
        patcher.setup(make_workspace(tmp_path))


def test_patcher_processes_findings_in_order_and_stops_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BBPATH", "/yocto")
    monkeypatch.setenv("TEST_AI_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.shutil.which",
        lambda executable, path=None: f"/venv/bin/{executable}",
    )
    calls: list[tuple[list[str], dict[str, object]]] = []

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run", run
    )
    patcher = OpenEmbeddedPatcher(make_config(tmp_path))
    workspace = make_workspace(tmp_path / "worker", state_dir=tmp_path / "worker-state")
    task = make_task()
    task.records["CVE-2025-5678"] = task.records["CVE-2025-1234"]

    assert patcher.patch(task, workspace)
    commands = [command for command, _ in calls]
    assert commands[0] == ["cve-agent", "--backend", "openai", "--verify-backend"]
    assert all(
        kwargs["cwd"] == workspace.build_dir and kwargs["env"]["BBPATH"] == "/yocto"
        for _, kwargs in calls
    )
    assert [
        command[2] for command in commands if command[0] == "cve-metadata-extractor"
    ] == [
        "CVE-2025-1234",
        "CVE-2025-5678",
    ]
    agent_commands = [command for command in commands if command[0] == "cve-agent"]
    assert agent_commands[0] == [
        "cve-agent",
        "--backend",
        "openai",
        "--verify-backend",
    ]
    assert [
        command[command.index("--cve-id") + 1] for command in agent_commands[1:]
    ] == ["CVE-2025-1234", "CVE-2025-5678"]
    metadata_file = workspace.state_dir / "oe-patcher" / "cve-metadata.json"
    assert [
        command[-1] for command in commands if command[0] == "cve-metadata-extractor"
    ] == [str(metadata_file), str(metadata_file)]


def test_patcher_stops_after_metadata_extraction_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BBPATH", "/yocto")
    monkeypatch.setenv("TEST_AI_KEY", "test-secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.shutil.which",
        lambda executable, path=None: f"/venv/bin/{executable}",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.oe_patcher.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(command, 0),
    )
    patcher = OpenEmbeddedPatcher(make_config(tmp_path))
    workspace = make_workspace(tmp_path / "worker")
    monkeypatch.setattr(
        patcher.extractor,
        "extract",
        lambda *args, **kwargs: False,
    )
    monkeypatch.setattr(
        patcher.agent,
        "patch",
        lambda *args, **kwargs: pytest.fail(
            "agent must not run after extraction failure"
        ),
    )

    assert not patcher.patch(make_task(), workspace)
