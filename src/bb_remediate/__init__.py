from dataclasses import dataclass
from pathlib import Path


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
        recipe: BitBake recipe identifying the package.
        layer: Layer containing the recipe.
        current_version: Current package version.
        records: Remediation records keyed by finding ID; may be empty.
    """

    recipe: str
    layer: str
    current_version: str
    records: dict[str, RemediationRecord]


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
    """Work unit for findings addressed by one layer revision.

    Attributes:
        layer: Target layer.
        packages: Affected recipes and their version requirements.
        remediation_record: Optional layer assessment proposal.
    """

    layer: str
    packages: list[LayerPackageVersion]
    remediation_record: LayerRemediationRecord | None = None


class PackageRemediationTaskFactory:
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
