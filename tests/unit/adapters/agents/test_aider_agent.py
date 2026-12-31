import subprocess
from pathlib import Path
from typing import Any

import pytest

from bb_remediate.adapters.agents.aider import AiderCLI
from bb_remediate.workflow_config import AgentConfig
from bb_remediate.workspace import Workspace


def make_workspace(tmp_path: Path, **env: str) -> Workspace:
    root = tmp_path / "repo"
    root.mkdir()
    state_dir = tmp_path / "state"
    return Workspace(
        root=root,
        build_dir=root,
        state_dir=state_dir,
        env={"PATH": "/usr/bin", **env},
    )


def test_aider_invocation_uses_workspace_settings_and_cleans_prompt_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, TEST_OPENAI_KEY="secret")
    calls: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((command, kwargs))
        prompt_file = Path(command[command.index("--message-file") + 1])
        assert prompt_file.read_text(encoding="utf-8") == "Update the code safely."
        return subprocess.CompletedProcess(command, 0, "done", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.subprocess.run",
        run,
    )
    cli = AiderCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            base_url="https://models.example/v1",
            credential_env="TEST_OPENAI_KEY",
        ),
        allow_remote_endpoint=True,
    )

    result = cli.invoke("Update the code safely.", workspace)

    command, kwargs = calls[0]
    assert result.succeeded
    assert result.stdout == "done"
    assert kwargs["cwd"] == workspace.root
    assert kwargs["env"]["OPENAI_API_KEY"] == "secret"
    assert kwargs["env"]["AIDER_OPENAI_API_KEY"] == "secret"
    assert "TEST_OPENAI_KEY" not in kwargs["env"]
    assert "secret" not in command
    assert command[command.index("--model") + 1] == "openai/gpt-example"
    assert command[command.index("--openai-api-base") + 1] == (
        "https://models.example/v1"
    )
    assert any(str(workspace.state_dir) in argument for argument in command)
    assert "--no-auto-commits" in command
    assert "--yes-always" not in command
    assert not Path(command[command.index("--message-file") + 1]).exists()


def test_aider_uses_requested_working_directory_and_subtree_context(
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
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.aider.subprocess.run", run)
    cli = AiderCLI(AgentConfig(provider="openai", model="gpt-example"))

    result = cli.invoke(
        "Update the code safely.",
        workspace,
        working_directory=working_directory,
    )

    assert result.succeeded
    assert captured["cwd"] == working_directory.resolve()
    assert "--subtree-only" in captured["command"]


def test_aider_read_only_invocation_uses_dry_run(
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
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    monkeypatch.setattr("bb_remediate.adapters.agents.aider.subprocess.run", run)
    cli = AiderCLI(AgentConfig(provider="openai", model="gpt-example"))

    result = cli.invoke("Assess without editing.", workspace, read_only=True)

    assert result.succeeded
    assert "--dry-run" in captured["command"]


def test_aider_rejects_nonexistent_working_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: pytest.fail("Aider must not run"),
    )
    cli = AiderCLI(AgentConfig(provider="openai", model="gpt-example"))

    with pytest.raises(NotADirectoryError, match="Agent working directory"):
        cli.invoke(
            "Update the code safely.",
            workspace,
            working_directory=workspace.root / "missing",
        )


def test_aider_requires_credentials_for_remote_openai_endpoint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path)
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    cli = AiderCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            credential_env="TEST_OPENAI_KEY",
        )
    )

    with pytest.raises(RuntimeError, match="TEST_OPENAI_KEY"):
        cli.invoke("Make a change.", workspace)


def test_aider_backend_verification_uses_dry_run_and_surfaces_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(tmp_path, OPENAI_API_KEY="secret")
    captured_command: list[str] = []

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_command.extend(command)
        assert "--dry-run" in command
        prompt_file = Path(command[command.index("--message-file") + 1])
        assert prompt_file.exists()
        return subprocess.CompletedProcess(command, 1, "", "provider unavailable")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.subprocess.run",
        run,
    )
    cli = AiderCLI(AgentConfig(provider="openai", model="gpt-example"))

    with pytest.raises(RuntimeError, match="provider unavailable"):
        cli.verify_backend(workspace)

    assert "--dry-run" in captured_command
    assert not Path(
        captured_command[captured_command.index("--message-file") + 1]
    ).exists()


def test_aider_rejects_non_openai_provider() -> None:
    with pytest.raises(ValueError, match="openai and local"):
        AiderCLI(AgentConfig(provider="azure", model="deployment"))


def test_aider_local_provider_requires_loopback_endpoint() -> None:
    with pytest.raises(ValueError, match="loopback"):
        AiderCLI(
            AgentConfig(
                provider="local",
                model="local-model",
                base_url="http://models.example/v1",
            )
        )


def test_aider_requires_opt_in_for_remote_custom_endpoint() -> None:
    with pytest.raises(ValueError, match="allow_remote_endpoint=True"):
        AiderCLI(
            AgentConfig(
                provider="openai",
                model="gpt-example",
                base_url="https://models.example/v1",
            )
        )


def test_aider_accepts_canonical_openai_endpoint_without_custom_opt_in() -> None:
    cli = AiderCLI(
        AgentConfig(
            provider="openai",
            model="gpt-example",
            base_url="https://api.openai.com/v1/",
        )
    )

    assert cli.config.base_url == "https://api.openai.com/v1/"


def test_aider_local_provider_uses_only_local_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = make_workspace(
        tmp_path,
        OPENAI_API_KEY="other-provider-secret",
        LOCAL_AI_KEY="local-secret",
    )
    captured_env: dict[str, str] = {}

    def run(command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_env.update(kwargs["env"])
        return subprocess.CompletedProcess(command, 0, "done", "")

    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.shutil.which",
        lambda executable, path=None: "/usr/bin/aider",
    )
    monkeypatch.setattr(
        "bb_remediate.adapters.agents.aider.subprocess.run",
        run,
    )
    cli = AiderCLI(
        AgentConfig(
            provider="local",
            model="local-model",
            base_url="http://127.0.0.1:11434/v1",
            credential_env="LOCAL_AI_KEY",
        )
    )

    cli.invoke("Make a change.", workspace)

    assert captured_env["OPENAI_API_KEY"] == "local-secret"
    assert captured_env["AIDER_OPENAI_API_KEY"] == "local-secret"
    assert "LOCAL_AI_KEY" not in captured_env
    assert "other-provider-secret" not in captured_env.values()
