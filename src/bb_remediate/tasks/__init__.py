"""Task models and orchestration for remediation workflows.

``RemediationTaskVisitor`` dispatches package and layer tasks to their
respective handlers. ``RemediationTask`` holds their shared state, while
``PackageRemediationTask`` and ``LayerRemediationTask`` represent work derived
from findings.
``RemediationTaskFactory`` provides a facade over the task factories.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    RemediationRecord,
)
from bb_remediate.patching.patcher_config import get_strategy_priority

if TYPE_CHECKING:
    from bb_remediate.adapters.pullrequest_backend import PullRequestBackend
    from bb_remediate.patching import PatchPrecondition
    from bb_remediate.workflow_config import WorkflowConfig
    from bb_remediate.workspace_manager import WorkspaceManager


def is_revision_record(record: RemediationRecord) -> bool:
    """Return whether a finding uses an applicable revision strategy."""
    return record.assessment_status in (
        None,
        "affected",
    ) and record.strategy in get_strategy_priority(has_fixed_version=True)


class RemediationTaskVisitor:
    """Visitor for package and layer remediation tasks."""

    def __init__(
        self,
        on_package_task: Callable[[PackageRemediationTask], Any],
        on_layer_task: Callable[[LayerRemediationTask], Any],
    ) -> None:
        """Create a visitor with handlers for each remediation task type.

        Args:
            on_package_task: Callback invoked for package remediation tasks.
            on_layer_task: Callback invoked for layer remediation tasks.
        """
        self._on_package_task = on_package_task
        self._on_layer_task = on_layer_task

    def visit_package_task(self, task: PackageRemediationTask) -> Any:
        """Dispatch a package task to its configured callback.

        Args:
            task: Package remediation task to visit.

        Returns:
            The value returned by the package-task callback.
        """
        return self._on_package_task(task)

    def visit_layer_task(self, task: LayerRemediationTask) -> Any:
        """Dispatch a layer task to its configured callback.

        Args:
            task: Layer remediation task to visit.

        Returns:
            The value returned by the layer-task callback.
        """
        return self._on_layer_task(task)


@dataclass
class RemediationTask(ABC):
    """Shared state and visitor contract for remediation work."""

    name: str
    feature_branch: str | None = field(default=None, kw_only=True)
    feature_head: str = field(default="", kw_only=True)
    is_resumable: bool = field(default=False, kw_only=True)
    records_commit: str = field(default="", kw_only=True)
    patch_precondition: PatchPrecondition | None = field(default=None, kw_only=True)

    @abstractmethod
    def accept(self, visitor: RemediationTaskVisitor) -> Any:
        """Dispatch this task to the appropriate visitor handler.

        Args:
            visitor: Visitor that handles the task.

        Returns:
            The value returned by the visitor's handler.
        """


@dataclass
class PackageRemediationTask(RemediationTask):
    """Package-scoped assessment or patching work unit."""

    layer: str
    current_version: str
    records: dict[str, RemediationRecord]

    def get_revision_records(self) -> dict[str, RemediationRecord]:
        """Return affected findings with approved fixed-version strategies."""
        return {
            key: record
            for key, record in self.records.items()
            if record.first_fixed_version and is_revision_record(record)
        }

    def accept(self, visitor: RemediationTaskVisitor) -> Any:
        """Accept a visitor and dispatch this package task.

        Args:
            visitor: Visitor that handles package and layer task types.

        Returns:
            The value returned by the visitor's package-task handler.
        """
        return visitor.visit_package_task(self)


@dataclass
class LayerRemediationTask(RemediationTask):
    """Work unit for findings addressed by a single upstream layer.

    A task must not combine recipes from multiple upstream layers. This
    boundary lets revision planning evaluate and configure strategies for the
    task's layer as a whole.
    """

    package_tasks: list[PackageRemediationTask] = field(default_factory=list)
    remediation_record: LayerRemediationRecord | None = None

    def accept(self, visitor: RemediationTaskVisitor) -> Any:
        """Accept a visitor and dispatch this layer task.

        Args:
            visitor: Visitor that handles package and layer task types.

        Returns:
            The value returned by the visitor's layer-task handler.
        """
        return visitor.visit_layer_task(self)


PACKAGE_SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "NEGLIGIBLE": 4,
}
UNASSESSED_PACKAGE_SEVERITY = len(PACKAGE_SEVERITY_ORDER)


def get_package_severity(task: PackageRemediationTask) -> int:
    """Return the highest finding severity priority in a package task.

    Args:
        task: Package task whose remediation records are evaluated.

    Returns:
        The lowest numeric severity rank among its records, or the unassessed
        rank if the task has no records or all severities are unknown.
    """
    return min(
        (
            PACKAGE_SEVERITY_ORDER.get(
                record.severity.upper(),
                UNASSESSED_PACKAGE_SEVERITY,
            )
            for record in task.records.values()
        ),
        default=UNASSESSED_PACKAGE_SEVERITY,
    )


def get_ordered_patch_tasks(
    package_tasks: list[PackageRemediationTask],
    layer_tasks: list[LayerRemediationTask],
) -> list[PackageRemediationTask | LayerRemediationTask]:
    """Order layer tasks and package tasks by finding severity and name.

    Layer tasks are prioritized using the most severe package finding among
    their recipes. Layer tasks are returned before package tasks with the
    same priority.

    Args:
        package_tasks: Package-scoped remediation tasks to order.
        layer_tasks: Layer-scoped remediation tasks to order.

    Returns:
        A combined list with layer tasks first, followed by package tasks,
        each ordered by priority and then name.
    """

    def priority(
        task: PackageRemediationTask | LayerRemediationTask,
    ) -> tuple[int, str, str]:
        def package_priority(task: PackageRemediationTask) -> tuple[int, str, str]:
            return get_package_severity(task), task.name.casefold(), ""

        def layer_priority(task: LayerRemediationTask) -> tuple[int, str, str]:
            recipes = sorted(package.name for package in task.package_tasks)
            severity = min(
                (
                    get_package_severity(package_task)
                    for package_task in task.package_tasks
                ),
                default=UNASSESSED_PACKAGE_SEVERITY,
            )
            return (
                severity,
                (recipes[0] if recipes else task.name).casefold(),
                task.name.casefold(),
            )

        return task.accept(
            RemediationTaskVisitor(
                on_package_task=package_priority,
                on_layer_task=layer_priority,
            )
        )

    ordered_layers = sorted(layer_tasks, key=priority)
    ordered_packages = sorted(package_tasks, key=priority)
    return [*ordered_layers, *ordered_packages]


class RemediationTaskFactory:
    """Facade for creating assessment, patch, and layer remediation tasks."""

    def __init__(
        self,
        config: WorkflowConfig,
        workspace_manager: WorkspaceManager,
        pull_request_backend: PullRequestBackend,
    ) -> None:
        """Initialize task factories for the configured workspace.

        Args:
            config: Workflow configuration used by all task factories.
            workspace_manager: Manager providing the integration workspace and
                Git operations.
            pull_request_backend: Backend used to discover open assessment
                pull requests.
        """
        from bb_remediate.tasks.assessment_task_factory import AssessmentTaskFactory
        from bb_remediate.tasks.layer_task_factory import LayerTaskFactory
        from bb_remediate.tasks.patch_task_factory import PatchTaskFactory

        integration_workspace = Path(workspace_manager.integration_workspace)
        self.assessment_factory = AssessmentTaskFactory(
            config,
            workspace_manager,
            pull_request_backend,
        )
        self.patch_factory = PatchTaskFactory(config, integration_workspace)
        self.layer_factory = LayerTaskFactory(config, integration_workspace)

    def create_assessment_tasks(self) -> list[PackageRemediationTask]:
        """Create package tasks for SBOM findings not yet assessed.

        Returns:
            Package tasks for findings not covered by existing proposals.
        """
        return self.assessment_factory.create_assessment_tasks()

    def create_patch_tasks(self) -> list[PackageRemediationTask]:
        """Create package tasks from approved remediation records.

        Returns:
            Package tasks representing remediation records ready for patching.
        """
        return self.patch_factory.create_patch_tasks()

    def create_layer_tasks(
        self,
        package_tasks: list[PackageRemediationTask],
    ) -> list[LayerRemediationTask]:
        """Create layer tasks from package patch tasks.

        Args:
            package_tasks: Package tasks whose findings may be addressed by
                upstream layer revisions.

        Returns:
            Layer tasks for applicable package findings.
        """
        return self.layer_factory.create_layer_tasks(package_tasks)
