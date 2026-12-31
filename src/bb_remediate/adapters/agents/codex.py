"""OpenAI Codex CLI adapter for bounded workspace patching."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from bb_remediate.adapters.agents import resolve_working_directory
from bb_remediate.adapters.agents.result import AgentCLIResult
from bb_remediate.workflow_config import AgentConfig, direct_openai_url
from bb_remediate.workspace import Workspace

_DEFAULT_TIMEOUT = 900.0
_BACKEND_CHECK_PROMPT = "Reply with exactly: backend verified."


class CodexCLI:
    """Run one non-interactive Codex task inside a prepared workspace.

    This adapter supports the direct OpenAI provider. It does not configure
    custom OpenAI-compatible endpoints or Codex local-provider profiles.
    """

    def __init__(
        self,
        config: AgentConfig,
        *,
        executable: str = "codex",
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> None:
        if config.provider != "openai":
            raise ValueError("CodexCLI supports only the openai provider")
        if not config.model or not config.model.strip():
            raise ValueError("An AI model is required for CodexCLI")
        direct_openai_url(config)
        if not config.credential_env or not config.credential_env.isidentifier():
            raise ValueError(
                "AI credential setting must be an environment variable name"
            )
        if not executable:
            raise ValueError("Codex executable must not be empty")
        if timeout <= 0:
            raise ValueError("Codex timeout must be positive")

        self.config = config
        self.executable = executable
        self.timeout = timeout

    def verify_backend(self, workspace: Workspace) -> None:
        """Check Codex and the configured model using a read-only request.

        This request may incur provider usage charges. Codex is explicitly
        restricted to read-only workspace access during verification.

        Args:
            workspace: Prepared task workspace used for backend validation.

        Raises:
            OSError: If Codex cannot be located or started.
            RuntimeError: If Codex or the configured backend is unusable.
            subprocess.TimeoutExpired: If verification exceeds the timeout.
        """
        result = self._run(
            _BACKEND_CHECK_PROMPT,
            workspace,
            timeout=self.timeout,
            sandbox="read-only",
        )
        if result.returncode != 0:
            details = result.stderr.strip() or f"exit status {result.returncode}"
            raise RuntimeError(f"Codex backend verification failed: {details}")

    def invoke(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        working_directory: Path | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> AgentCLIResult:
        """Run one prompt from a selected directory.

        Codex uses the selected directory for both its working directory and
        sandbox workspace root. ``read_only`` selects the read-only sandbox.

        Args:
            prompt: Instruction to send to Codex.
            workspace: Prepared workspace providing environment and repository
                context.
            working_directory: Optional starting directory for the process.
                Relative paths are resolved from the workspace root.
            timeout: Optional invocation deadline in seconds.
            read_only: Whether to use Codex's read-only sandbox.

        Returns:
            The process exit code and captured standard output and error.
        """
        if not prompt.strip():
            raise ValueError("Codex prompt must not be empty")
        deadline = self.timeout if timeout is None else timeout
        if deadline <= 0:
            raise ValueError("Codex timeout must be positive")

        directory = resolve_working_directory(workspace, working_directory)
        result = self._run(
            prompt,
            workspace,
            timeout=deadline,
            sandbox="read-only" if read_only else "workspace-write",
            working_directory=directory,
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
        sandbox: str,
        working_directory: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        executable = shutil.which(
            self.executable,
            path=workspace.env.get("PATH"),
        )
        if executable is None:
            raise OSError(f"Codex executable not found on PATH: {self.executable}")

        directory = working_directory or workspace.root
        command = [
            executable,
            "exec",
            "--cd",
            str(directory),
            "--model",
            self.config.model or "",
            "--sandbox",
            sandbox,
            "--ask-for-approval",
            "never",
            "--ephemeral",
            "-",
        ]
        return subprocess.run(
            command,
            cwd=directory,
            env=self._environment(workspace),
            input=prompt,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )

    def _environment(self, workspace: Workspace) -> dict[str, str]:
        env = dict(workspace.env)
        credential = workspace.env.get(self.config.credential_env)
        env.pop("OPENAI_API_KEY", None)
        env.pop("OPENAI_BASE_URL", None)
        if self.config.credential_env != "OPENAI_API_KEY":
            env.pop(self.config.credential_env, None)
        if not credential:
            raise RuntimeError(
                "AI credential environment variable "
                f"{self.config.credential_env} is unset"
            )
        env["OPENAI_API_KEY"] = credential
        env["OPENAI_BASE_URL"] = direct_openai_url(self.config)
        return env
