from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class RemediationTaskVisitor:
    """Visitor for package and layer remediation tasks."""

    def __init__(
        self,
        on_package_task: Callable[["PackageRemediationTask"], Any],
        on_layer_task: Callable[["LayerRemediationTask"], Any],
    ) -> None:
        """Create a visitor with the supplied callbacks.

        Args:
            on_package_task: Callback for package remediation tasks.
            on_layer_task: Callback for layer remediation tasks.
        """
        self._on_package_task = on_package_task
        self._on_layer_task = on_layer_task

    def visit_package_task(self, task: "PackageRemediationTask") -> Any:
        """Visit a package remediation task."""
        return self._on_package_task(task)

    def visit_layer_task(self, task: "LayerRemediationTask") -> Any:
        """Visit a layer remediation task."""
        return self._on_layer_task(task)


@dataclass
class RemediationRecord:
    """Proposal and context for one vulnerability.

    Attributes:
        vulnerability_id: SBOM finding identifier.
        recipe: Affected BitBake recipe.
        layer: Recipe's layer.
        current_version: Current package version.
        first_fixed_version: Earliest fixed package version.
        summary: Vulnerability summary.
        affected_sources: Affected source references.
        recommendation_rationale: Reason for the proposal.
        threat_model_context: Product threat-model context.
        strategy: Proposed remediation strategy.
        severity: Assessed severity.
        assessment_status: Marker for unmerged but processed records.
        source_path: Optional record source path.
    """

    vulnerability_id: str
    recipe: str
    layer: str
    current_version: str
    first_fixed_version: str
    summary: str
    affected_sources: list[str]
    recommendation_rationale: str
    threat_model_context: str
    strategy: str
    severity: str
    source_path: Path | None = None
    assessment_status: str | None = None


@dataclass
class PackageRemediationTask:
    """Package-scoped assessment or patching work unit.

    Attributes:
        name: Name of the task - here the BitBake recipe identifying the package.
        layer: Layer containing the recipe.
        current_version: Current package version.
        records: Remediation records keyed by finding ID; may be empty.
        feature_branch: Prepared feature branch for patching, if any.
    """

    name: str
    layer: str
    current_version: str
    records: dict[str, RemediationRecord]
    feature_branch: str | None = None

    def accept(self, visitor: RemediationTaskVisitor) -> Any:
        """Accept a visitor for the task."""
        return visitor.visit_package_task(self)


@dataclass
class LayerPackageVersion:
    """Package version requirements for layer revision selection.

    Attributes:
        recipe: Affected BitBake recipe.
        current_version: Current package version.
        first_fixed_versions: Finding IDs mapped to first fixed versions.
    """

    recipe: str
    current_version: str
    first_fixed_versions: dict[str, str]


@dataclass
class LayerRemediationRecord:
    """Human-review proposal for a layer revision change.

    Attributes:
        layer: Target layer.
        current_revision: Current layer revision.
        recommended_revision: Proposed revision.
        rationale: Reason for the proposal.
        side_effects: Known layer-wide effects or risks.
        affected_vulnerabilities: Finding IDs addressed.
        source_path: Optional record source path.
    """

    layer: str
    current_revision: str
    recommended_revision: str
    rationale: str
    side_effects: str
    affected_vulnerabilities: list[str]
    source_path: Path | None = None


@dataclass
class LayerRemediationTask:
    """Work unit for findings addressed by a single community layer.

    Attributes:
        name: Identity of the single community layer targeted by this task.
        packages: Affected recipes and version requirements. Every recipe must
            be supplied by the community layer identified by ``name``.
        remediation_record: Optional layer assessment proposal.
        feature_branch: Prepared feature branch for patching, if any.

    A task must not combine recipes from multiple community layers. This
    boundary lets revision planning evaluate and configure strategies for the
    task's layer as a whole.
    """

    name: str
    packages: list[LayerPackageVersion]
    remediation_record: LayerRemediationRecord | None = None
    feature_branch: str | None = None

    def accept(self, visitor: RemediationTaskVisitor) -> Any:
        """Accept a visitor for the task."""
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
    """Return the most severe finding priority for a package task.

    Tasks without findings, or with an unrecognized severity, sort after the
    defined severity levels.

    Args:
        task: Package task whose remediation records provide the severities.

    Returns:
        The priority index of the task's most severe finding.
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
    """Order layer and package tasks by remediation priority.

    Layer revision tasks precede all package tasks. Within each group, tasks
    affecting the most severe vulnerability are placed first, followed by
    case-insensitive task-name ordering for deterministic ties.

    Args:
        package_tasks: Package patch tasks and their approved finding records.
        layer_tasks: Layer revision tasks associated with package recipes.

    Returns:
        Layer tasks followed by package tasks, each sorted by priority.
    """
    severity_by_recipe: dict[str, int] = {}
    for task in package_tasks:
        severity = get_package_severity(task)
        severity_by_recipe[task.name] = min(
            severity_by_recipe.get(task.name, UNASSESSED_PACKAGE_SEVERITY),
            severity,
        )

    def priority(
        task: PackageRemediationTask | LayerRemediationTask,
    ) -> tuple[int, str, str]:
        def package_priority(task: PackageRemediationTask) -> tuple[int, str, str]:
            return get_package_severity(task), task.name.casefold(), ""

        def layer_priority(task: LayerRemediationTask) -> tuple[int, str, str]:
            recipes = sorted(package.recipe for package in task.packages)
            severity = min(
                (
                    severity_by_recipe.get(recipe, UNASSESSED_PACKAGE_SEVERITY)
                    for recipe in recipes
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
    """Creates package and layer remediation work units.

    Assessment tasks group unhandled SBOM findings. Patching tasks group approved
    records still present in the SBOM. Layer tasks group eligible package tasks.
    """

    def create_assessment_tasks(self) -> list[PackageRemediationTask]:
        """Group unhandled SBOM findings into package tasks.

        Returns:
            Assessment tasks.
        """

    def create_patch_tasks(self) -> list[PackageRemediationTask]:
        """Rebuild tasks from approved records still present in the SBOM.

        Returns:
            Pending package tasks.
        """

    def create_layer_tasks(
        self, package_tasks: list[PackageRemediationTask]
    ) -> list[LayerRemediationTask]:
        """Group assessed package tasks by layer.

        Args:
            package_tasks: Assessed package tasks.

        Returns:
            Layer revision tasks.
        """
