"""Adapters for external AI agent command-line tools."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

from bb_remediate.adapters.agents.result import AgentCLIResult
from bb_remediate.workspace import Workspace

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


class AgentCLIType(str, Enum):
    """Supported coding-agent command-line interfaces."""

    CODEX = "codex"
    AIDER = "aider"
    COPILOT = "copilot"
    UNSUPPORTED = "unsupported"

    def __str__(self) -> str:
        """Return the configuration value."""
        return self.value


def resolve_working_directory(
    workspace: Workspace,
    working_directory: Path | None,
) -> Path:
    """Resolve and validate the directory used to launch an agent.

    Relative paths are resolved from the workspace root.

    Args:
        workspace: Prepared task workspace providing the default directory.
        working_directory: Optional absolute or workspace-relative directory.

    Returns:
        The resolved existing directory.

    Raises:
        NotADirectoryError: If the selected path does not exist as a directory.
    """
    directory = working_directory or workspace.root
    if not directory.is_absolute():
        directory = workspace.root / directory
    directory = directory.resolve()
    if not directory.is_dir():
        raise NotADirectoryError(f"Agent working directory does not exist: {directory}")
    return directory


class AgentCLI(Protocol):
    """One-shot AI CLI interface shared by code and revision patchers.

    Implementations should be safe to reuse for concurrent invocations in
    distinct workspaces. Any session state or cache must be isolated by
    workspace. Trust or confirmation-bypass options must remain disabled.
    """

    def verify_backend(self, workspace: Workspace) -> None:
        """Validate the configured executable and provider before patching.

        Args:
            workspace: Prepared task workspace used for backend validation.

        Raises:
            OSError: If the validation command cannot be started.
            RuntimeError: If the executable or configured backend is unusable.
            subprocess.TimeoutExpired: If validation exceeds its deadline.
        """
        ...

    def invoke(
        self,
        prompt: str,
        workspace: Workspace,
        *,
        working_directory: Path | None = None,
        timeout: float | None = None,
        read_only: bool = False,
    ) -> AgentCLIResult:
        """Run one non-interactive request from a selected working directory.

        Implementations use ``workspace.root`` when ``working_directory`` is
        omitted and preserve ``workspace.env`` so BitBake settings and AI
        credentials are consistent with the task workspace. The working
        directory controls where the CLI starts; it is not guaranteed to be a
        complete filesystem security boundary. Prompt content and process
        output may contain source code, diffs, or build data; treat both as
        sensitive.

        Args:
            prompt: Task-specific instruction assembled by the patcher.
            workspace: Prepared task workspace to inspect and modify.
            working_directory: Existing directory where the agent should work.
                Relative paths are resolved from ``workspace.root``. Defaults
                to ``workspace.root``. This selects the starting directory but
                does not guarantee a filesystem security boundary.
            timeout: Optional invocation deadline in seconds.
            read_only: Restrict the invocation to read-only workspace access.

        Returns:
            The completed process status and captured text output.

        Raises:
            OSError: If the CLI process cannot be started.
            RuntimeError: If the invocation fails before producing a process
                result.
            subprocess.TimeoutExpired: If the invocation exceeds ``timeout``.
        """
        ...


def create_agent_cli(config: WorkflowConfig) -> AgentCLI:
    """Create the coding-agent CLI selected by workflow configuration.

    Args:
        config: Workflow settings containing the CLI name and shared AI
            provider configuration.

    Returns:
        The configured Aider or Codex adapter.

    Raises:
        ValueError: If the selected CLI name is unsupported or its provider
            settings are invalid.
    """
    from bb_remediate.adapters.agents.aider import AiderCLI
    from bb_remediate.adapters.agents.codex import CodexCLI
    from bb_remediate.adapters.agents.copilot import CopilotCLI

    if config.agent_cli == AgentCLIType.CODEX:
        return CodexCLI(config.agent_config)
    if config.agent_cli == AgentCLIType.AIDER:
        return AiderCLI(config.agent_config)
    if config.agent_cli == AgentCLIType.COPILOT:
        return CopilotCLI(config.agent_config)
    raise ValueError(
        f"Unsupported agent CLI {config.agent_cli!r}; choose "
        "'codex', 'aider', or 'copilot'"
    )
