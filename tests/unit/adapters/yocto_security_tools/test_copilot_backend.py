"""Tests for the cve-agent Copilot backend."""

import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import create_autospec

import pytest
from cve_agent.backend import available_backends

from bb_remediate.adapters.agents.copilot import CopilotPermissions, CopilotRunner
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.yocto_security_tools import cve_agent_entrypoint
from bb_remediate.adapters.yocto_security_tools.copilot_backend import (
    CopilotCveBackend,
)


def test_entrypoint_registers_github_for_backend_verification(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(
        CopilotCveBackend,
        "is_available",
        lambda self: True,
    )
    monkeypatch.setattr(
        CopilotCveBackend,
        "verify",
        lambda self: __import__(
            "cve_agent.backend", fromlist=["VerifyResult"]
        ).VerifyResult(True),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "cve-agent-entrypoint",
            "--backend",
            "github",
            "--model",
            "copilot-model",
            "--verify-backend",
        ],
    )

    with pytest.raises(SystemExit) as exit_info:
        cve_agent_entrypoint.main()

    assert exit_info.value.code == 0
    assert "github" in available_backends()
    assert "Backend 'github' verified: OK" in capsys.readouterr().out


def test_verify_uses_real_marker_and_read_only_permissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = CopilotCveBackend()
    backend.configure({"model": "copilot-model"})
    captured: dict[str, Any] = {}
    monkeypatch.setenv("COPILOT_GITHUB_TOKEN", "secret")
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.copilot_backend.shutil.which",
        lambda executable: (
            "/usr/bin/copilot"
            if executable == "copilot"
            else "/usr/bin/bb-remediate-sandboxed-git"
        ),
    )
    monkeypatch.setattr(CopilotRunner, "check_version", lambda *args, **kwargs: None)

    def run(
        self: CopilotRunner,
        prompt: str,
        environ: dict[str, str],
        *,
        cwd: Path,
        timeout: int,
        permissions: CopilotPermissions,
        state_dir: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        del self, environ, state_dir
        captured.update(
            prompt=prompt, cwd=cwd, timeout=timeout, permissions=permissions
        )
        return subprocess.CompletedProcess(["copilot"], 0, "cve-agent-verify-v1", "")

    monkeypatch.setattr(CopilotRunner, "run", run)

    assert backend.verify().ok
    assert captured["timeout"] == 30
    assert captured["prompt"].startswith("Reply with exactly cve-agent-verify-v1")
    assert captured["permissions"].available_tools == ("read",)
    assert captured["permissions"].deny_tools == ("write", "shell")


def test_session_scopes_writes_and_does_not_treat_exit_as_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = tmp_path / "recipe"
    workspace.mkdir()
    git = create_autospec(GitClient, instance=True)
    git.git_path.return_value = workspace / ".git" / "MERGE_MSG"
    backend = CopilotCveBackend(git)
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.copilot_backend.shutil.which",
        lambda executable: (
            "/usr/bin/copilot"
            if executable == "copilot"
            else "/usr/bin/bb-remediate-sandboxed-git"
        ),
    )
    monkeypatch.setattr(CopilotRunner, "check_version", lambda *args, **kwargs: None)
    monkeypatch.setattr(backend, "_check_resolution", lambda path: False)
    monkeypatch.setenv("BUILDDIR", str(tmp_path / "build"))
    (tmp_path / "build").mkdir()

    def run(
        self: CopilotRunner,
        prompt: str,
        environ: dict[str, str],
        *,
        cwd: Path,
        timeout: int,
        permissions: CopilotPermissions,
        state_dir: Path | None = None,
        output_prefix: str = "copilot-",
    ) -> subprocess.CompletedProcess[str]:
        del self, environ, output_prefix
        captured.update(
            prompt=prompt,
            cwd=cwd,
            timeout=timeout,
            permissions=permissions,
            state_dir=state_dir,
        )
        return subprocess.CompletedProcess(["copilot"], 0, "done", "")

    monkeypatch.setattr(CopilotRunner, "run", run)
    result = backend.run_session(
        "Resolve the conflict.",
        workspace,
        {"recipe/source.c", "recipe/source.h"},
        "copilot-model",
        120,
        False,
    )

    assert not result.resolved
    assert "unresolved" in result.failure_reason
    assert "bb-remediate-sandboxed-git" in captured["prompt"]
    assert captured["prompt"].endswith("Resolve the conflict.")
    assert captured["timeout"] == 120
    permissions = captured["permissions"]
    assert permissions.available_tools == ("read", "write", "shell")
    assert permissions.allowed_directories == (tmp_path / "build",)
    assert f"write({workspace / 'recipe/source.c'})" in permissions.allow_tools
    assert (
        f"write({workspace.parent.parent / 'cve_agent' / 'recipe' / 'conclusion.json'})"
        in permissions.allow_tools
    )
    assert f"write({workspace / '.git' / 'MERGE_MSG'})" in permissions.allow_tools
    assert "shell(bb-remediate-sandboxed-git:*)" in permissions.allow_tools
    assert "shell(tee:*)" not in permissions.allow_tools
    assert "shell(echo:*)" not in permissions.allow_tools
    assert "shell(cat:*)" not in permissions.allow_tools
    assert "shell(find .:*)" not in permissions.allow_tools
    assert "shell(git format-patch:*)" not in permissions.allow_tools
    assert "shell(git add:*)" not in permissions.allow_tools


@pytest.mark.parametrize(
    ("outcome", "message"),
    [
        (subprocess.CompletedProcess(["copilot"], 7), "exited 7"),
        (subprocess.TimeoutExpired(["copilot"], 5), "timed out"),
    ],
)
def test_session_reports_process_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    outcome: subprocess.CompletedProcess[str] | subprocess.TimeoutExpired,
    message: str,
) -> None:
    workspace = tmp_path / "recipe"
    workspace.mkdir()
    git = create_autospec(GitClient, instance=True)
    git.git_path.return_value = workspace / ".git" / "MERGE_MSG"
    backend = CopilotCveBackend(git)
    monkeypatch.setenv("BUILDDIR", str(tmp_path))
    monkeypatch.setattr(
        "bb_remediate.adapters.yocto_security_tools.copilot_backend.shutil.which",
        lambda executable: (
            "/usr/bin/copilot"
            if executable == "copilot"
            else "/usr/bin/bb-remediate-sandboxed-git"
        ),
    )
    monkeypatch.setattr(CopilotRunner, "check_version", lambda *args, **kwargs: None)

    def run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if isinstance(outcome, subprocess.TimeoutExpired):
            raise outcome
        return outcome

    monkeypatch.setattr(CopilotRunner, "run", run)
    result = backend.run_session(
        "Resolve.", workspace, {"file.c"}, "copilot-model", 5, False
    )

    assert not result.resolved
    assert message in result.failure_reason


@pytest.mark.parametrize(
    ("in_progress", "has_unmerged", "resolved"),
    [
        (True, False, False),
        (False, True, False),
        (False, False, True),
    ],
)
def test_resolution_inspection_uses_git_client(
    tmp_path: Path,
    in_progress: bool,
    has_unmerged: bool,
    resolved: bool,
) -> None:
    workspace = tmp_path / "recipe"
    git = create_autospec(GitClient, instance=True)
    state = workspace / ".git" / "CHERRY_PICK_HEAD"
    if in_progress:
        state.parent.mkdir(parents=True)
        state.touch()
    git.git_path.side_effect = lambda _workspace, name: (
        state if name == "CHERRY_PICK_HEAD" else workspace / ".git" / name
    )
    git.read_output.return_value = "UU recipe/source.c\n" if has_unmerged else ""

    assert CopilotCveBackend(git)._check_resolution(workspace) is resolved
    assert git.git_path.call_count == (1 if in_progress else 2)
    if in_progress:
        git.read_output.assert_not_called()
    else:
        git.read_output.assert_called_once_with(workspace, "status")


def test_resolution_inspection_fails_closed_on_git_error(tmp_path: Path) -> None:
    git = create_autospec(GitClient, instance=True)
    git.git_path.side_effect = RuntimeError("Git unavailable")

    assert not CopilotCveBackend(git)._check_resolution(tmp_path)
