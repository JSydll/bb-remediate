"""Result type for one-shot coding-agent CLI invocations."""

from dataclasses import dataclass


@dataclass(frozen=True)
class AgentCLIResult:
    """Raw result of one completed AI CLI invocation.

    ``succeeded`` reflects only the process exit status; it is not a
    correctness or patch-validation result.
    """

    returncode: int
    stdout: str
    stderr: str

    @property
    def succeeded(self) -> bool:
        """Return whether the CLI process exited successfully."""
        return self.returncode == 0
