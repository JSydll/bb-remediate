"""Patch results and externally supplied patcher interfaces."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from bb_remediate.workspace import Workspace

if TYPE_CHECKING:
    from bb_remediate.tasks import PackageRemediationTask

from bb_remediate.patching.patcher_config import PatcherStrategy


@dataclass(frozen=True)
class RemediationRecordChange:
    """Proposal for changes to one existing, approved remediation record."""

    path: Path | None
    recipe: str
    layer: str
    vulnerability_id: str
    reason: str
    first_fixed_version: str | None = None
    strategy: PatcherStrategy | None = None

    def __post_init__(self) -> None:
        """Normalize a proposed replacement strategy."""
        if self.strategy is not None:
            object.__setattr__(self, "strategy", PatcherStrategy(self.strategy))


@dataclass(frozen=True)
class PatchPrecondition:
    """Represents a dependency to another patch possibly still pending review, required to be merged before the current one.

    Attributes:
        pull_request: Identifier or URL for the required predecessor.
        ready: Whether the dependency is merged and the patch is validated.
    """

    pull_request: str
    ready: bool


@dataclass(frozen=True)
class PatchResult:
    """Describe patch success or proposed record changes requiring review.

    Attributes:
        succeeded: Whether the patch is ready for staging.
        changes: Assessment changes requiring renewed review.
        precondition: Precondition that gates product PR readiness, if any.
        continued: Whether existing published work was resumed.
    """

    succeeded: bool
    changes: tuple[RemediationRecordChange, ...] = ()
    precondition: PatchPrecondition | None = field(default=None, kw_only=True)
    continued: bool = field(default=False, kw_only=True)

    def __bool__(self) -> bool:
        return self.succeeded


@runtime_checkable
class UpstreamPatcher(Protocol):
    """Protocol for applying existing upstream patches."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Find and apply suitable patches.

        Args:
            task: Package task to patch.
            workspace: Prepared workspace context for external commands.
        """
        ...
