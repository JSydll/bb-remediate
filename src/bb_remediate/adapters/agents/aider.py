"""Aider CLI adapter for OpenAI-compatible coding models."""

from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from bb_remediate.adapters.agents import resolve_working_directory
from bb_remediate.adapters.agents.result import AgentCLIResult
from bb_remediate.workflow_config import AgentConfig, direct_openai_url
from bb_remediate.workspace import Workspace

_DEFAULT_TIMEOUT = 900.0
_BACKEND_CHECK_PROMPT = "Reply with exactly: backend verified."


class AiderCLI:
    """Invoke Aider once per request using shared workflow AI settings.

    Provider support is limited to direct OpenAI and local OpenAI-compatible
    endpoints. Azure and other provider-specific Aider configurations are not
    translated by this adapter.

    Aider applies file edits without ``--yes-always`` and automatic commits
    are disabled. The user must run this adapter only where autonomous file
    edits are authorized. Read-only requests use Aider's ``--dry-run`` mode.
    """

    def __init__(
        self,
        config: AgentConfig,
        *,
        executable: str = "aider",
        timeout: float = _DEFAULT_TIMEOUT,
        allow_remote_endpoint: bool = False,
    ) -> None:
        if config.provider not in {"openai", "local"}:
            raise ValueError("AiderCLI supports only the openai and local providers")
        if not config.model or not config.model.strip():
            raise ValueError("An AI model is required for AiderCLI")
        if not executable:
            raise ValueError("Aider executable must not be empty")
        if timeout <= 0:
            raise ValueError("Aider timeout must be positive")

        self.config = config
        self.executable = executable
        self.timeout = timeout
        self.allow_remote_endpoint = allow_remote_endpoint
        self._validate_endpoint()
        if not config.credential_env or not config.credential_env.isidentifier():
            raise ValueError(
                "AI credential setting must be an environment variable name"
            )

    def verify_backend(self, workspace: Workspace) -> None:
        """Check the executable and make a non-editing request to the model.

        The verification request may incur provider usage charges. Aider's
        ``--dry-run`` mode prevents changes to the task worktree.

        Args:
            workspace: Prepared task workspace used for backend validation.

        Raises:
            OSError: If Aider cannot be located or started.
            RuntimeError: If the configured model cannot be reached.
            subprocess.TimeoutExpired: If verification exceeds the timeout.
        """
        result = self._run(
            _BACKEND_CHECK_PROMPT,
            workspace,
            timeout=self.timeout,
            dry_run=True,
        )

        if result.returncode != 0:
            details = result.stderr.strip() or f"exit status {result.returncode}"
            raise RuntimeError(f"Aider backend verification failed: {details}")

    def invoke(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        working_directory: Path | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> AgentCLIResult:
        """Run one Aider message from a selected directory without auto-committing.

        Aider starts in ``working_directory`` and uses subtree-only repository
        context when a directory is explicitly selected. This is a best-effort
        scope, not a filesystem security boundary.

        Args:
            prompt: Instruction to send to Aider.
            workspace: Prepared workspace providing environment and repository
                context.
            working_directory: Optional starting directory for the process.
                Relative paths are resolved from the workspace root.
            timeout: Optional invocation deadline in seconds.
            read_only: Whether to request Aider's dry-run mode.

        Returns:
            The process exit code and captured standard output and error.
        """
        if not prompt.strip():
            raise ValueError("Aider prompt must not be empty")
        deadline = self.timeout if timeout is None else timeout
        if deadline <= 0:
            raise ValueError("Aider timeout must be positive")

        directory = resolve_working_directory(workspace, working_directory)
        result = self._run(
            prompt,
            workspace,
            timeout=deadline,
            dry_run=read_only,
            working_directory=directory,
            subtree_only=working_directory is not None,
        )

        return AgentCLIResult(
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    def _run(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        timeout: float,
        dry_run: bool,
        working_directory: Path | None = None,
        subtree_only: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        workspace.state_dir.mkdir(parents=True, exist_ok=True)
        executable = self._find_executable(workspace)
        with tempfile.TemporaryDirectory(
            prefix="aider-",
            dir=workspace.state_dir,
        ) as state_dir_name:
            state_dir = Path(state_dir_name)
            os.chmod(state_dir, 0o700)
            prompt_file = state_dir / "prompt.txt"
            prompt_file.write_text(prompt, encoding="utf-8")
            os.chmod(prompt_file, 0o600)
            command = self._command(
                executable,
                state_dir,
                prompt_file,
                subtree_only=subtree_only,
            )
            if dry_run:
                command.append("--dry-run")
            return subprocess.run(
                command,
                cwd=working_directory or workspace.root,
                env=self._environment(workspace),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )

    def _command(
        self,
        executable: str,
        state_dir: Path,
        prompt_file: Path,
        *,
        subtree_only: bool = False,
    ) -> list[str]:
        model = self.config.model or ""
        if not model.startswith("openai/"):
            model = f"openai/{model}"
        command = [
            executable,
            "--model",
            model,
            "--message-file",
            str(prompt_file),
            "--exit",
            "--no-auto-commits",
            "--no-stream",
            "--no-check-update",
            "--no-analytics",
            "--no-restore-chat-history",
            "--input-history-file",
            str(state_dir / "input-history.txt"),
            "--chat-history-file",
            str(state_dir / "chat-history.md"),
            "--llm-history-file",
            str(state_dir / "llm-history.jsonl"),
        ]
        if self.config.base_url:
            command.extend(["--openai-api-base", self.config.base_url])
        if subtree_only:
            command.append("--subtree-only")
        return command

    def _environment(self, workspace: Workspace) -> dict[str, str]:
        env = dict(workspace.env)
        credential = workspace.env.get(self.config.credential_env)
        env.pop("OPENAI_API_KEY", None)
        env.pop("AIDER_OPENAI_API_KEY", None)
        if self.config.credential_env not in {
            "OPENAI_API_KEY",
            "AIDER_OPENAI_API_KEY",
        }:
            env.pop(self.config.credential_env, None)
        if self.config.provider == "local":
            credential = credential or "local"
        else:
            if not credential and _is_loopback_url(self.config.base_url):
                credential = "local"
            if not credential:
                raise RuntimeError(
                    "AI credential environment variable "
                    f"{self.config.credential_env} is unset"
                )
        env["OPENAI_API_KEY"] = credential
        env["AIDER_OPENAI_API_KEY"] = credential
        return env

    def _find_executable(self, workspace: Workspace) -> str:
        executable = shutil.which(
            self.executable,
            path=workspace.env.get("PATH"),
        )
        if executable is None:
            raise OSError(f"Aider executable not found on PATH: {self.executable}")
        return executable

    def _validate_endpoint(self) -> None:
        if self.config.provider == "local":
            if not self.config.base_url:
                raise ValueError("The local provider requires a base URL")
            parsed = urlsplit(self.config.base_url)
            if parsed.scheme not in {"http", "https"} or not _is_loopback_url(
                self.config.base_url
            ):
                raise ValueError("The local provider base URL must use loopback")
        elif self.config.base_url:
            parsed = urlsplit(self.config.base_url)
            if self.config.provider == "openai":
                try:
                    direct_openai_url(self.config)
                except ValueError:
                    pass
                else:
                    return
            if not parsed.scheme or not parsed.hostname:
                raise ValueError("AI base URL must include a scheme and hostname")
            is_loopback = _is_loopback_url(self.config.base_url)
            if parsed.scheme not in {"https", "http"} or (
                parsed.scheme == "http" and not is_loopback
            ):
                raise ValueError("Remote AI base URLs must use HTTPS")
            if not is_loopback and not self.allow_remote_endpoint:
                raise ValueError(
                    "Remote custom AI endpoints require allow_remote_endpoint=True"
                )


def _is_loopback_url(url: str | None) -> bool:
    if not url:
        return False
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if hostname is None:
        return False
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False
