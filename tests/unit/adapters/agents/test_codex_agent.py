import subprocess
from pathlib import Path
from typing import Any

import pytest

from bb_remediate.adapters.agents import AgentCLIType, create_agent_cli
from bb_remediate.adapters.agents.aider import AiderCLI
from bb_remediate.adapters.agents.codex import CodexCLI
from bb_remediate.adapters.agents.copilot import CopilotCLI
from bb_remediate.workflow_config import AgentConfig, WorkflowConfig
from bb_remediate.workspace import Workspace


def make_workspace(tmp_path: Path, **env: str) -> Workspace:
    root = tmp_path / "repo"
    root.mkdir()
    return Workspace(
        root=root,
        build_dir=root,
        state_dir=tmp_path / "state",
        env={"PATH": "/usr/bin", **env},
    )


def test_codex_invocation_uses_workspace_write_sandbox_and_stdin_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, TEST_OPENAI_KEY="secret")
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "done", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.subprocess.run",
        run,
    )
    cli = CodexCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            credential_env="TEST_OPENAI_KEY",
        )
    )

    result = cli.invoke("Update the code safely.", workspace)

    command, kwargs = calls[0]
    assert result.succeeded
    assert result.stdout == "done"
    assert kwargs["cwd"] == workspace.root
    assert kwargs["input"] == "Update the code safely."
    assert kwargs["env"]["OPENAI_API_KEY"] == "secret"
    assert kwargs["env"]["OPENAI_BASE_URL"] == "https://api.openai.com/v1"
    assert "TEST_OPENAI_KEY" not in kwargs["env"]
    assert "secret" not in command
    assert "Update the code safely." not in command
    assert command[1:3] == ["exec", "--cd"]
    assert command[command.index("--cd") + 1] == str(workspace.root)
    assert command[command.index("--model") + 1] == "gpt-example"
    assert command[command.index("--sandbox") + 1] == "workspace-write"
    assert command[command.index("--ask-for-approval") + 1] == "never"
    assert "--ephemeral" in command
    assert command[-1] == "-"


def test_codex_uses_working_directory_for_command_and_process(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    working_directory = workspace.root / "source"
    working_directory.mkdir()
    captured: dict[str, Any] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.update(kwargs)
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, "done", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.codex.subprocess.run", run)
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))

    result = cli.invoke(
        "Update the code safely.",
        workspace,
        working_directory=working_directory,
    )

    assert result.succeeded
    assert captured["cwd"] == working_directory.resolve()
    command = captured["command"]
    assert command[command.index("--cd") + 1] == str(working_directory.resolve())


def test_codex_read_only_invocation_uses_read_only_sandbox(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    captured: dict[str, Any] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured["command"] = command
        captured.update(kwargs)
        return subprocess.CompletedProcess(command, 0, "candidate JSON", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.codex.subprocess.run", run)
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))

    result = cli.invoke("Assess without editing.", workspace, read_only=True)

    assert result.succeeded
    assert captured["command"][captured["command"].index("--sandbox") + 1] == (
        "read-only"
    )


def test_codex_resolves_relative_working_directory_from_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    working_directory = workspace.root / "source"
    working_directory.mkdir()
    captured: dict[str, Any] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured.update(kwargs)
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, "done", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.codex.subprocess.run", run)
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))

    cli.invoke(
        "Update the code safely.",
        workspace,
        working_directory=Path("source"),
    )

    assert captured["cwd"] == working_directory.resolve()


def test_codex_rejects_nonexistent_working_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: pytest.fail("Codex must not run"),
    )
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))

    with pytest.raises(NotADirectoryError, match="Agent working directory"):
        cli.invoke(
            "Update the code safely.",
            workspace,
            working_directory=workspace.root / "missing",
        )


def test_codex_backend_verification_is_read_only_and_surfaces_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 1, "", "provider unavailable")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.subprocess.run",
        run,
    )
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))

    with pytest.raises(RuntimeError, match="provider unavailable"):
        cli.verify_backend(workspace)

    command, kwargs = calls[0]
    assert command[command.index("--sandbox") + 1] == "read-only"
    assert kwargs["input"] == "Reply with exactly: backend verified."


def test_codex_rejects_missing_configured_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path)
    calls: list[dict[str, Any]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(kwargs)
        return subprocess.CompletedProcess(command, 1, "", "not authenticated")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.shutil.which",
        lambda executable, path=None: "/usr/bin/codex",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.codex.subprocess.run",
        run,
    )
    cli = CodexCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            credential_env="TEST_OPENAI_KEY",
        )
    )

    with pytest.raises(RuntimeError, match="TEST_OPENAI_KEY is unset"):
        cli.invoke("Make a change.", workspace)
    assert not calls


def test_codex_accepts_only_canonical_openai_endpoint() -> None:
    with pytest.raises(ValueError, match="openai provider"):
        CodexCLI(AgentConfig(provider="local", model="local-model"))
    cli = CodexCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            base_url="https://api.openai.com/v1/",
        )
    )
    assert cli.config.base_url == "https://api.openai.com/v1/"
    with pytest.raises(ValueError, match="Direct OpenAI base URL"):
        CodexCLI(
            AgentConfig(
                provider="openai",
                model="gpt-example",
                base_url="https://models.example/v1",
            )
        )


def test_codex_requires_model_and_non_empty_prompt(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="model"):
        CodexCLI(AgentConfig(provider="openai"))

    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    cli = CodexCLI(AgentConfig(provider="openai", model="gpt-example"))
    with pytest.raises(ValueError, match="prompt"):
        cli.invoke(" \n ", workspace)


def test_workflow_config_defaults_to_copilot_agent_cli(tmp_path: Path) -> None:
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        agent_config=AgentConfig(provider="github", model="gpt-example"),
    )

    assert config.agent_cli is AgentCLIType.COPILOT
    assert isinstance(create_agent_cli(config), CopilotCLI)


def test_workflow_config_can_select_aider_agent_cli(tmp_path: Path) -> None:
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        agent_config=AgentConfig(
            provider="local",
            model="local-model",
            base_url="http://127.0.0.1:11434/v1",
        ),
        agent_cli="aider",
    )

    assert config.agent_cli is AgentCLIType.AIDER
    assert isinstance(create_agent_cli(config), AiderCLI)


def test_workflow_config_rejects_unknown_agent_cli_at_factory(
    tmp_path: Path,
) -> None:
    config = WorkflowConfig(
        image_name="image",
        workspace_roots=[tmp_path],
        product_layer=tmp_path / "meta-product",
        sbom_path=tmp_path / "sbom.json",
        product_context=tmp_path / "context.json",
        product_name="test-product",
        product_variant="test-variant",
        agent_cli="unsupported",  # type: ignore[arg-type]
    )

    with pytest.raises(ValueError, match="Unsupported agent CLI"):
        create_agent_cli(config)
