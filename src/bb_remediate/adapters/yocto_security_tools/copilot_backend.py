"""GitHub Copilot backend for Yocto Security Tools cve-agent."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from collections.abc import Mapping
from pathlib import Path

from cve_agent import get_agent_dir
from cve_agent.backend import (
    VERIFY_MARKER,
    VERIFY_PROMPT,
    VERIFY_TIMEOUT,
    AIBackend,
    SessionResult,
    VerifyResult,
)
from shared import build_git_env

from bb_remediate.adapters.agents.copilot import (
    CopilotPermissions,
    CopilotRunner,
)
from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.yocto_security_tools import SANDBOXED_GIT_TOOL

_SHELL_TOOLS = (
    "shell(devtool build:*)",
    "shell(bitbake -c cleansstate:*)",
    f"shell({SANDBOXED_GIT_TOOL}:*)",
)


class CopilotCveBackend(AIBackend):
    """Drive Copilot through cve-agent's guarded backport session."""

    name = "github"
    default_model = None

    def __init__(self, git: GitClient | None = None) -> None:
        """Initialize the backend with replaceable Git operations.

        Args:
            git: Git adapter to use for repository inspection.
        """
        self.git = git or GitClient()
        self.model: str | None = None
        self.runner: CopilotRunner | None = None

    def configure(
        self,
        options: Mapping[str, object],
        environ: Mapping[str, str] | None = None,
    ) -> None:
        """Store the model resolved by cve-agent's CLI configuration.

        Args:
            options: Parsed cve-agent command-line options.
            environ: Effective process environment, unused by this backend.
        """
        del environ
        model = options.get("model")
        self.model = str(model).strip() if model is not None else None
        self.runner = (
            CopilotRunner(self.model, "COPILOT_GITHUB_TOKEN") if self.model else None
        )

    def is_available(self) -> bool:
        """Return whether the pinned CLI and a Copilot token are available."""
        if self.runner is None or not os.environ.get("COPILOT_GITHUB_TOKEN"):
            return False
        if shutil.which(SANDBOXED_GIT_TOOL) is None:
            return False
        try:
            executable = self.runner.find_executable(os.environ)
        except OSError:
            return False
        return self.runner.is_pinned_version(executable)

    def tool_preamble(self) -> str:
        """Describe the host-validated Git mutation tool for cve-agent."""
        return (
            f"Use `{SANDBOXED_GIT_TOOL}` for Git mutations. It accepts "
            "`add`, `rm`, `checkout-ours`, and `checkout-theirs` with exactly "
            "one authorized path, plus `commit -m MESSAGE` after staging "
            "authorized files, `amend -m MESSAGE` or `amend --no-edit`, and the no-argument "
            "`cherry-pick-continue`, `cherry-pick-abort`, and "
            "`cherry-pick-skip` sequencer actions. The same command provides "
            "bounded `status`, `diff`, `head`, and `log` read operations. "
            "Direct Git commands and other mutation-capable shell utilities "
            "are unavailable.\n\n"
        )

    def verify(self) -> VerifyResult:
        """Run a bounded read-only Copilot marker round trip."""
        if self.runner is None:
            return VerifyResult(False, "an explicit model is required")
        if shutil.which(SANDBOXED_GIT_TOOL) is None:
            return VerifyResult(False, f"'{SANDBOXED_GIT_TOOL}' not found on PATH")
        if not os.environ.get("COPILOT_GITHUB_TOKEN"):
            return VerifyResult(False, "COPILOT_GITHUB_TOKEN is unset")
        try:
            self.runner.check_version(os.environ, cwd=Path.cwd())
            result = self.runner.run(
                VERIFY_PROMPT,
                _cve_environment(),
                cwd=Path.cwd(),
                timeout=VERIFY_TIMEOUT,
                permissions=CopilotPermissions.read_only(),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return VerifyResult(False, type(error).__name__)
        except RuntimeError as error:
            return VerifyResult(False, str(error))
        if result.returncode != 0:
            return VerifyResult(False, f"exited {result.returncode}")
        if VERIFY_MARKER not in result.stdout:
            return VerifyResult(False, "responded without the expected marker")
        return VerifyResult(True)

    def run_session(
        self,
        prompt: str,
        workspace_path: Path,
        allowed_files: set,
        model: str,
        timeout: int,
        interactive: bool,
    ) -> SessionResult:
        """Run a constrained Copilot session inside a guarded cve-agent workspace.

        Args:
            prompt: cve-agent conflict-resolution instructions.
            workspace_path: Prepared recipe Git worktree.
            allowed_files: Repository-relative paths authorized by cve-agent.
            model: Resolved model shared by all workflow components.
            timeout: Non-interactive session deadline in seconds.
            interactive: Whether cve-agent requested later human review.

        Returns:
            A session result that is resolved only after Git has no conflicts
            or in-progress operation.
        """
        del interactive
        if not model.strip():
            return SessionResult(
                resolved=False,
                duration=0.0,
                failure_reason="an explicit model is required",
            )
        runner = CopilotRunner(model.strip(), "COPILOT_GITHUB_TOKEN")
        if shutil.which(SANDBOXED_GIT_TOOL) is None:
            return SessionResult(
                resolved=False,
                duration=0.0,
                failure_reason=f"{SANDBOXED_GIT_TOOL} is unavailable",
            )
        permissions = self._permissions(workspace_path, allowed_files)
        if permissions is None:
            return SessionResult(
                resolved=False,
                duration=0.0,
                failure_reason="Copilot workspace prerequisites are unavailable",
            )
        start = time.monotonic()
        try:
            runner.check_version(os.environ, cwd=workspace_path)
            runner.extra_environment = {
                "BB_REMEDIATE_COPILOT_ALLOWED_FILES": json.dumps(sorted(allowed_files))
            }
            result = runner.run(
                self.assembled_instructions() + "\n\n" + prompt,
                _cve_environment(),
                cwd=workspace_path,
                timeout=timeout,
                state_dir=get_agent_dir(workspace_path) / "copilot-state",
                permissions=permissions,
            )
        except subprocess.TimeoutExpired:
            return SessionResult(
                resolved=False,
                duration=time.monotonic() - start,
                failure_reason="Copilot session timed out",
            )
        except (OSError, RuntimeError) as error:
            return SessionResult(
                resolved=False,
                duration=time.monotonic() - start,
                failure_reason=f"Copilot could not start: {error}",
            )
        duration = time.monotonic() - start
        if result.returncode != 0:
            return SessionResult(
                resolved=False,
                duration=duration,
                failure_reason=f"Copilot exited {result.returncode}",
            )
        resolved = self._check_resolution(workspace_path)
        return SessionResult(
            resolved=resolved,
            duration=duration,
            failure_reason="" if resolved else "Git conflicts remain unresolved",
        )

    def _permissions(
        self,
        workspace_path: Path,
        allowed_files: set,
    ) -> CopilotPermissions | None:
        build_dir = _yocto_build_directory()
        if build_dir is None:
            return None
        merge_message = self.git.git_path(workspace_path, "MERGE_MSG")
        if merge_message is None:
            return None
        conclusion = get_agent_dir(workspace_path) / "conclusion.json"
        allowed = [
            "read",
            *(f"write({workspace_path / path})" for path in sorted(allowed_files)),
            f"write({conclusion})",
            f"write({merge_message})",
            *_SHELL_TOOLS,
        ]
        return CopilotPermissions(
            available_tools=("read", "write", "shell"),
            allow_tools=tuple(allowed),
            allowed_directories=(build_dir,),
        )

    def _check_resolution(self, workspace_path: Path) -> bool:
        try:
            if any(
                path is not None and path.is_file()
                for name in ("CHERRY_PICK_HEAD", "MERGE_HEAD")
                if (path := self.git.git_path(workspace_path, name)) is not None
            ):
                return False
            return not any(
                line and len(line) >= 2 and (line[0] == "U" or line[1] == "U")
                for line in self.git.read_output(workspace_path, "status").splitlines()
            )
        except RuntimeError:
            return False


def _yocto_build_directory() -> Path | None:
    configured = os.environ.get("BUILDDIR")
    if configured:
        path = Path(configured).resolve()
        return path if path.is_dir() else None
    bbpath = os.environ.get("BBPATH", "").split(":", maxsplit=1)[0]
    if bbpath:
        path = Path(bbpath).resolve()
        return path.parent if path.name == "conf" and path.parent.is_dir() else path
    return None


def _cve_environment() -> dict[str, str]:
    environment = build_git_env()
    token = os.environ.get("COPILOT_GITHUB_TOKEN")
    if token:
        environment["COPILOT_GITHUB_TOKEN"] = token
    return environment
