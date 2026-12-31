"""GitHub Copilot CLI adapter for bounded workspace patching."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from bb_remediate.adapters.agents import resolve_working_directory
from bb_remediate.adapters.agents.result import AgentCLIResult
from bb_remediate.workflow_config import AgentConfig
from bb_remediate.workspace import Workspace

COPILOT_CLI_VERSION = "1.0.129"
_DEFAULT_TIMEOUT = 900.0
_BACKEND_MARKER = "backend verified"
_BACKEND_CHECK_PROMPT = f"Reply with exactly: {_BACKEND_MARKER}"
_CONFLICTING_AUTH_ENV = (
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
)


class CopilotCLI:
    """Run GitHub Copilot non-interactively with an isolated state directory."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        executable: str = "copilot",
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        if config.provider != "github":
            raise ValueError("CopilotCLI supports only the github provider")
        if config.base_url:
            raise ValueError("CopilotCLI does not support a custom base URL")
        if not config.model or not config.model.strip():
            raise ValueError("An AI model is required for CopilotCLI")
        if not config.credential_env or not config.credential_env.isidentifier():
            raise ValueError("AI credential setting must be an environment variable name")
        if not executable:
            raise ValueError("Copilot executable must not be empty")
        if timeout <= 0:
            raise ValueError("Copilot timeout must be positive")
        self.config = config
        self.executable = executable
        self.timeout = timeout

    def verify_backend(self, workspace: Workspace) -> None:
        """Verify the pinned CLI and a bounded read-only model round trip.

        Args:
            workspace: Prepared task workspace used for backend validation.

        Raises:
            OSError: If Copilot cannot be located or started.
            RuntimeError: If the version, authentication, or response is invalid.
            subprocess.TimeoutExpired: If verification exceeds its deadline.
        """
        executable = self._executable(workspace)
        self._verify_version(executable, workspace)
        result = self._run(
            _BACKEND_CHECK_PROMPT,
            workspace,
            executable=executable,
            timeout=self.timeout,
            read_only=True,
        )
        if result.returncode != 0:
            details = result.stderr.strip() or f"exit status {result.returncode}"
            raise RuntimeError(f"Copilot backend verification failed: {details}")
        if result.stdout.strip() != _BACKEND_MARKER:
            raise RuntimeError(
                "Copilot backend verification failed: unexpected response"
            )

    def invoke(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        working_directory: Path | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> AgentCLIResult:
        """Run one prompt from a selected workspace directory.

        Args:
            prompt: Task-specific instruction sent through standard input.
            workspace: Prepared task workspace providing environment and state.
            working_directory: Optional workspace-relative or absolute directory.
            timeout: Optional invocation deadline in seconds.
            read_only: Prohibit write and shell tools for the invocation.

        Returns:
            The redacted process status and captured text output.
        """
        if not prompt.strip():
            raise ValueError("Copilot prompt must not be empty")
        deadline = self.timeout if timeout is None else timeout
        if deadline <= 0:
            raise ValueError("Copilot timeout must be positive")
        directory = resolve_working_directory(workspace, working_directory)
        result = self._run(
            prompt,
            workspace,
            executable=self._executable(workspace),
            timeout=deadline,
            read_only=read_only,
            working_directory=directory,
        )
        return AgentCLIResult(
            returncode=result.returncode,
            stdout=self._redact(result.stdout, workspace),
            stderr=self._redact(result.stderr, workspace),
        )

    def _run(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        executable: str,
        timeout: float,
        read_only: bool,
        working_directory: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        directory = working_directory or workspace.root
        workspace.state_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="copilot-", dir=workspace.state_dir
        ) as state_name:
            state_dir = Path(state_name)
            os.chmod(state_dir, 0o700)
            home_dir = state_dir / "home"
            cache_dir = state_dir / "cache"
            log_dir = state_dir / "logs"
            home_dir.mkdir(mode=0o700)
            cache_dir.mkdir(mode=0o700)
            log_dir.mkdir(mode=0o700)
            command = self._command(executable, log_dir, read_only=read_only)
            return subprocess.run(
                command,
                cwd=directory,
                env=self._environment(workspace, home_dir, cache_dir),
                input=prompt,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )

    def _command(
        self,
        executable: str,
        log_dir: Path,
        *,
        read_only: bool,
    ) -> list[str]:
        command = [
            executable,
            "--model",
            self.config.model or "",
            "--no-ask-user",
            "--no-auto-update",
            "--no-color",
            "--no-custom-instructions",
            "--no-experimental",
            "--disable-builtin-mcps",
            "--disable-client-telemetry",
            "--disallow-temp-dir",
            "--sync-session=off",
            "--sandbox",
            "--log-dir",
            str(log_dir),
            "--log-level",
            "error",
            "--secret-env-vars",
            f"{self.config.credential_env},COPILOT_GITHUB_TOKEN",
            "-s",
        ]
        if read_only:
            command.extend(
                [
                    "--available-tools=read",
                    "--allow-tool=read",
                    "--deny-tool=write",
                    "--deny-tool=shell",
                ]
            )
        else:
            command.extend(
                [
                    "--available-tools=read,write,shell",
                    "--allow-tool=write",
                    "--allow-tool=shell",
                ]
            )
        return command

    def _environment(
        self,
        workspace: Workspace,
        home_dir: Path,
        cache_dir: Path,
    ) -> dict[str, str]:
        env = dict(workspace.env)
        credential = workspace.env.get(self.config.credential_env)
        if not credential:
            raise RuntimeError(
                "AI credential environment variable "
                f"{self.config.credential_env} is unset"
            )
        for name in _CONFLICTING_AUTH_ENV:
            env.pop(name, None)
        if self.config.credential_env not in _CONFLICTING_AUTH_ENV:
            env.pop(self.config.credential_env, None)
        for name in (
            "COPILOT_ALLOW_ALL",
            "COPILOT_ALLOW_PROCESS_SPAWN",
            "COPILOT_PROVIDERS_CONFIG",
            "COPILOT_PROVIDER_API_KEY",
            "COPILOT_PROVIDER_API_KEY_COMMAND",
            "GITHUB_COPILOT_PROMPT_MODE_EXTENSIONS",
        ):
            env.pop(name, None)
        env["COPILOT_GITHUB_TOKEN"] = credential
        env["COPILOT_HOME"] = str(home_dir)
        env["COPILOT_CACHE_HOME"] = str(cache_dir)
        env["COPILOT_DISABLE_LOGIN_SHELL_ENV"] = "1"
        return env

    def _executable(self, workspace: Workspace) -> str:
        executable = shutil.which(self.executable, path=workspace.env.get("PATH"))
        if executable is None:
            raise OSError(f"Copilot executable not found on PATH: {self.executable}")
        return executable

    def _verify_version(self, executable: str, workspace: Workspace) -> None:
        workspace.state_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="copilot-version-", dir=workspace.state_dir
        ) as state_name:
            result = subprocess.run(
                [executable, "--version"],
                cwd=workspace.root,
                env=self._environment(
                    workspace, Path(state_name), Path(state_name) / "cache"
                ),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        output = f"{result.stdout}\n{result.stderr}"
        if result.returncode != 0:
            raise RuntimeError("Unable to determine Copilot CLI version")
        match = re.search(r"GitHub Copilot CLI (\d+\.\d+\.\d+)", output)
        if match is None or match.group(1) != COPILOT_CLI_VERSION:
            actual = match.group(1) if match else "unknown"
            raise RuntimeError(
                f"Copilot CLI {COPILOT_CLI_VERSION} is required; found {actual}"
            )

    def _redact(self, value: str, workspace: Workspace) -> str:
        secret = workspace.env.get(self.config.credential_env)
        return value.replace(secret, "[REDACTED]") if secret else value
