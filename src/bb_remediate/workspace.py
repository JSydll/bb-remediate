"""Prepare and run commands in isolated remediation workspaces.

Each workspace captures its repository and build paths together with the
environment needed by BitBake and external remediation tools.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True)
class Workspace:
    """Prepared execution context for a remediation workspace.

    Attributes:
        root: Repository clone used for task changes.
        build_dir: BitBake build directory and default command working directory.
        state_dir: Workspace-specific directory for persistent task state.
        env: Captured process environment, including workspace setup and AI
            credentials.
        command_runner: Replaceable command execution adapter.
    """

    root: Path
    build_dir: Path
    state_dir: Path
    env: Mapping[str, str] = field(repr=False)
    command_runner: Callable[..., subprocess.CompletedProcess[Any]] | None = field(
        default=None,
        repr=False,
        compare=False,
    )

    @classmethod
    def prepare(
        cls,
        root: Path,
        state_dir: Path,
        *,
        init_script: Path | None = None,
        build_dir: Path | None = None,
        setup_timeout_seconds: float = 300.0,
        command_runner: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    ) -> Workspace:
        """Create a workspace context and capture its exported environment.

        If ``init_script`` is set, it is sourced in a short-lived Bash process
        with ``build_dir`` as its argument. The resulting exported variables
        are stored for subsequent commands.

        Args:
            root: Repository clone root.
            state_dir: Directory for workspace-specific persistent state.
            init_script: Optional Yocto environment setup script to source.
            build_dir: Optional build directory. Relative paths are resolved
                from ``root``; defaults to ``root``.
            setup_timeout_seconds: Maximum seconds to source ``init_script``.
            command_runner: Replaceable command execution adapter.

        Returns:
            A prepared workspace context with resolved paths and environment.

        Raises:
            RuntimeError: If sourcing ``init_script`` fails.
            OSError: If the setup process cannot be started.
        """
        root = root.resolve()
        configured_build_dir = build_dir or root
        if not configured_build_dir.is_absolute():
            configured_build_dir = root / configured_build_dir
        configured_build_dir = configured_build_dir.resolve()

        env = os.environ.copy()
        runner = command_runner or subprocess.run
        if init_script is not None:
            if setup_timeout_seconds <= 0:
                raise ValueError("Workspace setup timeout must be positive")
            script = init_script.expanduser().resolve()
            try:
                result = runner(
                    [
                        "bash",
                        "--noprofile",
                        "--norc",
                        "-c",
                        'source "$1" "$2" >/dev/null && env -0',
                        "bb-remediate",
                        str(script),
                        str(configured_build_dir),
                    ],
                    cwd=root,
                    env=env,
                    capture_output=True,
                    check=False,
                    timeout=setup_timeout_seconds,
                )
            except subprocess.TimeoutExpired as error:
                raise RuntimeError(
                    f"Workspace setup timed out after "
                    f"{setup_timeout_seconds:g}s for {root}"
                ) from error
            if result.returncode != 0:
                stderr = result.stderr.decode(errors="replace").strip()
                raise RuntimeError(
                    f"Unable to prepare BitBake environment for {root}: {stderr}"
                )
            env = _parse_environment(result.stdout)

        return cls(
            root=root,
            build_dir=configured_build_dir,
            state_dir=state_dir.resolve(),
            env=MappingProxyType(env),
            command_runner=command_runner,
        )

    def run(
        self,
        command: Sequence[str],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = False,
        capture_output: bool = False,
        text: bool = True,
        input: str | None = None,
        unset_env: Sequence[str] = (),
        timeout: float = 3600.0,
    ) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
        """Run a command using this workspace's directory and environment.

        Per-command environment values override the captured workspace values.

        Args:
            command: Executable and arguments to run.
            cwd: Optional command working directory. Defaults to ``build_dir``.
            env: Optional environment overrides for this command.
            check: If ``True``, raise when the command exits unsuccessfully.
            capture_output: If ``True``, capture standard output and error.
            text: If ``True``, decode captured output as text; otherwise return
                bytes.
            input: Optional text sent to the process's standard input.
            unset_env: Inherited environment names removed before applying
                per-command overrides.
            timeout: Maximum seconds to wait for the command.

        Returns:
            The completed subprocess result.

        Raises:
            subprocess.CalledProcessError: If ``check`` is true and the command
                returns a non-zero status.
            OSError: If the executable cannot be started.
            RuntimeError: If the command exceeds its timeout.
        """
        if timeout <= 0:
            raise ValueError("Workspace command timeout must be positive")
        try:
            environment = dict(self.env)
            for name in unset_env:
                environment.pop(name, None)
            environment.update(env or {})
            runner = self.command_runner or subprocess.run
            return runner(
                list(command),
                cwd=cwd or self.build_dir,
                env=environment,
                input=input,
                check=check,
                capture_output=capture_output,
                text=text,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            rendered_command = " ".join(command)
            raise RuntimeError(
                f"Workspace command timed out after {timeout:g}s in "
                f"{cwd or self.build_dir}: {rendered_command}"
            ) from error

    def __hash__(self) -> int:
        """Return a hash based on the repository root.

        Returns:
            The hash value used to identify this workspace by its root path.
        """
        return hash(self.root)

    def __eq__(self, other: object) -> bool:
        """Compare workspaces by their repository roots.

        Args:
            other: Object to compare with this workspace.

        Returns:
            ``True`` if ``other`` is a workspace with the same root path.
        """
        return isinstance(other, Workspace) and self.root == other.root


def _parse_environment(output: bytes) -> dict[str, str]:
    environment: dict[str, str] = {}
    for entry in output.split(b"\0"):
        if not entry:
            continue
        key, separator, value = entry.partition(b"=")
        if separator:
            environment[key.decode()] = value.decode()
    return environment
