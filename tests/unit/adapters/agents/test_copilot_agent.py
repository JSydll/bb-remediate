"""Tests for the GitHub Copilot coding adapter."""

import subprocess
from pathlib import Path
from typing import Any

import pytest

from bb_remediate.adapters.agents import AgentCLIType, create_agent_cli
from bb_remediate.adapters.agents.copilot import COPILOT_CLI_VERSION, CopilotCLI
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig
from bb_remediate.workspace import Workspace


def make_workspace(tmp_path: Path, **env: str) -> Workspace:
    root = tmp_path / "repo"
    root.mkdir(parents=True)
    return Workspace(
        root=root,
        build_dir=root,
        state_dir=tmp_path / "state",
        env={"PATH": "/usr/bin", **env},
    )


def test_copilot_invocation_uses_headless_sandboxed_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(
        tmp_path,
        COPILOT_TOKEN="secret",
        GH_TOKEN="competing-token",
        COPILOT_ALLOW_ALL="true",
    )
    captured: dict[str, Any] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["command"] = command
        captured.update(kwargs)
        return subprocess.CompletedProcess(command, 0, "done secret", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.shutil.which",
        lambda executable, path=None: "/usr/bin/copilot",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.copilot.subprocess.run", run)

    result = CopilotCLI(
        AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        )
    ).invoke("Update source.", workspace)

    command = captured["command"]
    assert result.stdout == "done [REDACTED]"
    assert captured["input"] == "Update source."
    assert captured["env"]["COPILOT_GITHUB_TOKEN"] == "secret"
    assert "COPILOT_TOKEN" not in captured["env"]
    assert "GH_TOKEN" not in captured["env"]
    assert "COPILOT_ALLOW_ALL" not in captured["env"]
    assert captured["cwd"] == workspace.root
    assert "--sandbox" in command
    assert "--no-ask-user" in command
    assert "--no-auto-update" in command
    assert "--disable-builtin-mcps" in command
    assert "--available-tools=read,write,shell" in command
    assert "--allow-tool=write" in command
    assert "--allow-tool=shell" in command
    assert "--allow-all" not in command
    assert "--allow-all-tools" not in command
    assert "--allow-all-paths" not in command
    assert "secret" not in command
    assert "Update source." not in command
    assert not any(tmp_path.glob("state/copilot-*"))


def test_copilot_read_only_invocation_removes_write_and_shell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, COPILOT_TOKEN="secret")
    captured: list[str] = []
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.shutil.which",
        lambda executable, path=None: "/usr/bin/copilot",
    )

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.extend(command)
        return subprocess.CompletedProcess(command, 0, "read", "")

    monkeypatch.setattr("bb_remediate.adapters.agents.copilot.subprocess.run", run)
    CopilotCLI(
        AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        )
    ).invoke("Inspect source.", workspace, read_only=True)

    assert "--available-tools=read" in captured
    assert "--deny-tool=write" in captured
    assert "--deny-tool=shell" in captured


def test_copilot_backend_verification_checks_version_and_marker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, COPILOT_TOKEN="secret")
    calls: list[list[str]] = []
    call_kwargs: list[dict[str, Any]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        call_kwargs.append(kwargs)
        if "--version" in command:
            return subprocess.CompletedProcess(
                command, 0, f"GitHub Copilot CLI {COPILOT_CLI_VERSION}.\n", ""
            )
        return subprocess.CompletedProcess(command, 0, "backend verified", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.shutil.which",
        lambda executable, path=None: "/usr/bin/copilot",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.copilot.subprocess.run", run)

    CopilotCLI(
        AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        )
    ).verify_backend(workspace)

    assert calls[0][-1] == "--version"
    assert "--available-tools=read" in calls[1]
    assert call_kwargs[1]["input"] == "Reply with exactly: backend verified"


def test_copilot_rejects_wrong_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, COPILOT_TOKEN="secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.shutil.which",
        lambda executable, path=None: "/usr/bin/copilot",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.subprocess.run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, "GitHub Copilot CLI 0.0.1.\n", ""
        ),
    )
    cli = CopilotCLI(
        AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        )
    )

    with pytest.raises(RuntimeError, match=COPILOT_CLI_VERSION):
        cli.verify_backend(workspace)


def test_copilot_requires_credential_and_propagates_process_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path)
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.shutil.which",
        lambda executable, path=None: "/usr/bin/copilot",
    )
    cli = CopilotCLI(
        AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        )
    )
    with pytest.raises(RuntimeError, match="COPILOT_TOKEN is unset"):
        cli.invoke("Inspect.", workspace, read_only=True)

    timeout_workspace = make_workspace(tmp_path / "timeout", COPILOT_TOKEN="secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.copilot.subprocess.run",
        lambda command, **kwargs: (_ for _ in ()).throw(
            subprocess.TimeoutExpired(command, 1)
        ),
    )
    with pytest.raises(subprocess.TimeoutExpired):
        cli.invoke("Inspect.", timeout_workspace, timeout=1, read_only=True)


def test_factory_selects_copilot_only_for_github_provider(tmp_path: Path) -> None:
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        agent_config=AgentConfig(
            provider="github",
            model="gpt-common",
            credential_env="COPILOT_TOKEN",
        ),
        agent_cli="copilot",
    )

    assert config.agent_cli is AgentCLIType.COPILOT
    assert isinstance(create_agent_cli(config), CopilotCLI)

    with pytest.raises(ValueError, match="github provider"):
        create_agent_cli(
            WorkflowConfig(
                image_name="image",
                workspace_roots=[tmp_path],
                product_layer=tmp_path / "meta-product",
                sbom_path=tmp_path / "sbom.json",
                product_context=tmp_path / "context.json",
                product_name="test-product",
                product_variant="test-variant",
                agent_config=AgentConfig(provider="openai", model="gpt-common"),
                agent_cli="copilot",
            )
        )
