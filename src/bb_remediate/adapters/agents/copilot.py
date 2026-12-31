"""GitHub Copilot CLI adapter for bounded workspace patching."""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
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


@dataclass(frozen=True)
class CopilotPermissions:
    """Bound the tools and directories available to one Copilot run."""

    available_tools: tuple[str, ...]
    allow_tools: tuple[str, ...] = ()
    deny_tools: tuple[str, ...] = ()
    allowed_directories: tuple[Path, ...] = ()

    @classmethod
    def read_only(cls) -> CopilotPermissions:
        """Return permissions for a model response without write or shell access."""
        return cls(
            available_tools=("read",),
            allow_tools=("read",),
            deny_tools=("write", "shell"),
        )

    @classmethod
    def workspace_write(cls) -> CopilotPermissions:
        """Return the general coding-adapter workspace permissions."""
        return cls(
            available_tools=("read", "write", "shell"),
            allow_tools=("write", "shell"),
        )


@dataclass
class CopilotRunner:
    """Run the pinned Copilot CLI with isolated state and sanitized auth."""

    model: str
    credential_env: str
    executable: str = "copilot"
    extra_environment: Mapping[str, str] = field(default_factory=dict)

    def find_executable(self, environ: Mapping[str, str]) -> str:
        """Return the configured executable from an effective environment."""
        executable = shutil.which(self.executable, path=environ.get("PATH"))
        if executable is None:
            raise OSError(f"Copilot executable not found on PATH: {self.executable}")
        return executable

    def check_version(
        self,
        environ: Mapping[str, str],
        *,
        cwd: Path,
        state_dir: Path | None = None,
    ) -> None:
        """Require the reviewed Copilot CLI version before invocation.

        Args:
            environ: Effective process environment containing credentials.
            cwd: Process working directory.
            state_dir: Optional parent for isolated CLI state.

        Raises:
            OSError: If Copilot cannot be started.
            RuntimeError: If the version cannot be confirmed.
        """
        executable = self.find_executable(environ)
        with self._state_directory(state_dir, prefix="copilot-version-") as isolated:
            result = subprocess.run(
                [executable, "--version"],
                cwd=cwd,
                env=self._environment(environ, isolated),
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

    def is_pinned_version(self, executable: str) -> bool:
        """Return whether an executable is exactly the reviewed CLI version."""
        try:
            result = subprocess.run(
                [executable, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        output = f"{result.stdout}\n{result.stderr}"
        match = re.search(r"GitHub Copilot CLI (\d+\.\d+\.\d+)", output)
        return bool(match and match.group(1) == COPILOT_CLI_VERSION)

    def run(
        self,
        prompt: str,
        environ: Mapping[str, str],
        *,
        cwd: Path,
        permissions: CopilotPermissions,
        timeout: float,
        state_dir: Path | None = None,
        output_prefix: str = "copilot-",
    ) -> subprocess.CompletedProcess[str]:
        """Run Copilot once with isolated state and a piped prompt.

        Args:
            prompt: Sensitive instruction sent only through standard input.
            environ: Effective process environment containing credentials.
            cwd: Process working directory.
            permissions: Tool and directory permissions for this invocation.
            timeout: Process deadline in seconds.
            state_dir: Optional parent for isolated CLI state.
            output_prefix: Prefix used for the temporary state directory.

        Returns:
            The completed Copilot process.
        """
        executable = self.find_executable(environ)
        with self._state_directory(state_dir, prefix=output_prefix) as isolated:
            command = self._command(executable, isolated / "logs", permissions)
            return subprocess.run(
                command,
                cwd=cwd,
                env=self._environment(environ, isolated),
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
        permissions: CopilotPermissions,
    ) -> list[str]:
        log_dir.mkdir(mode=0o700)
        command = [
            executable,
            "--model",
            self.model,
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
            f"{self.credential_env},COPILOT_GITHUB_TOKEN",
            "-s",
            f"--available-tools={','.join(permissions.available_tools)}",
        ]
        for directory in permissions.allowed_directories:
            command.extend(["--add-dir", str(directory)])
        for tool in permissions.allow_tools:
            command.append(f"--allow-tool={tool}")
        for tool in permissions.deny_tools:
            command.append(f"--deny-tool={tool}")
        return command

    def _environment(
        self,
        environ: Mapping[str, str],
        isolated: Path,
    ) -> dict[str, str]:
        env = dict(environ)
        credential = environ.get(self.credential_env)
        if not credential:
            raise RuntimeError(
                f"AI credential environment variable {self.credential_env} is unset"
            )
        for name in _CONFLICTING_AUTH_ENV:
            env.pop(name, None)
        if self.credential_env not in _CONFLICTING_AUTH_ENV:
            env.pop(self.credential_env, None)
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
        home_dir = isolated / "home"
        cache_dir = isolated / "cache"
        home_dir.mkdir(mode=0o700)
        cache_dir.mkdir(mode=0o700)
        env["COPILOT_HOME"] = str(home_dir)
        env["COPILOT_CACHE_HOME"] = str(cache_dir)
        env["COPILOT_DISABLE_LOGIN_SHELL_ENV"] = "1"
        env.update(self.extra_environment)
        return env

    @staticmethod
    @contextmanager
    def _state_directory(
        state_dir: Path | None,
        *,
        prefix: str,
    ):
        if state_dir is not None:
            state_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=prefix, dir=state_dir) as state_name:
            yield Path(state_name)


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
            raise ValueError(
                "AI credential setting must be an environment variable name"
            )
        if not executable:
            raise ValueError("Copilot executable must not be empty")
        if timeout <= 0:
            raise ValueError("Copilot timeout must be positive")
        self.config = config
        self.executable = executable
        self.timeout = timeout
        self.runner = CopilotRunner(
            model=config.model or "",
            credential_env=config.credential_env,
            executable=executable,
        )

    def verify_backend(self, workspace: Workspace) -> None:
        """Verify the pinned CLI and a bounded read-only model round trip.

        Args:
            workspace: Prepared task workspace used for backend validation.

        Raises:
            OSError: If Copilot cannot be located or started.
            RuntimeError: If the version, authentication, or response is invalid.
            subprocess.TimeoutExpired: If verification exceeds its deadline.
        """
        self.runner.check_version(
            workspace.env,
            cwd=workspace.root,
            state_dir=workspace.state_dir,
        )
        result = self.runner.run(
            _BACKEND_CHECK_PROMPT,
            workspace.env,
            cwd=workspace.root,
            state_dir=workspace.state_dir,
            timeout=self.timeout,
            permissions=CopilotPermissions.read_only(),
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
        result = self.runner.run(
            prompt,
            workspace.env,
            cwd=directory,
            state_dir=workspace.state_dir,
            timeout=deadline,
            permissions=(
                CopilotPermissions.read_only()
                if read_only
                else CopilotPermissions.workspace_write()
            ),
        )
        return AgentCLIResult(
            returncode=result.returncode,
            stdout=self._redact(result.stdout, workspace),
            stderr=self._redact(result.stderr, workspace),
        )

    def _redact(self, value: str, workspace: Workspace) -> str:
        secret = workspace.env.get(self.config.credential_env)
        return value.replace(secret, "[REDACTED]") if secret else value
