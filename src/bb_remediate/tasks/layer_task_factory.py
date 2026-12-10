"""Groups package assessment results into layer remediation tasks.

Only affected findings with fixed versions are grouped; existing layer records
are reused when they still cover the required vulnerabilities.
"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import quote

from bb_remediate.assessment.remediation_records import (
    LayerRemediationRecord,
    layer_record_from_payload,
    load_record_payload,
    records_directory,
)
from bb_remediate.tasks import (
    LayerPackageVersion,
    LayerRemediationTask,
    PackageRemediationTask,
)
from bb_remediate.workflow_config import WorkflowConfig

_REVISION_STRATEGIES = {
    "recipe_version_update_cherrypick",
    "layer_revision_update",
    "package_upgrade",
}


class DuplicateLayerRecordError(ValueError):
    """Raised when one layer has several remediation record files."""


class LayerTaskFactory:
    """Group fixed-version package requirements by their source layer."""

    def __init__(self, config: WorkflowConfig, workspace: Path) -> None:
        """Initialize the factory for a workspace.

        Args:
            config: Workflow configuration used to locate remediation records.
            workspace: Workspace root containing remediation records.
        """
        self.config = config
        self.workspace = Path(workspace).resolve()
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def create_layer_tasks(
        self,
        package_tasks: list[PackageRemediationTask],
    ) -> list[LayerRemediationTask]:
        """Group affected package findings into layer remediation tasks.

        Args:
            package_tasks: Package assessment tasks to aggregate.

        Returns:
            Layer tasks sorted by layer name, with existing applicable records.
            Layers with duplicate record files are skipped.

        Raises:
            ValueError: If one recipe has conflicting current versions.
        """
        packages_by_layer: dict[str, dict[str, LayerPackageVersion]] = {}
        tasks_by_layer: dict[str, list[PackageRemediationTask]] = {}
        for task in package_tasks:
            first_fixed_versions = {
                record.vulnerability_id: record.first_fixed_version
                for record in task.records.values()
                if record.first_fixed_version
                and record.assessment_status in (None, "affected")
                and record.strategy in _REVISION_STRATEGIES
            }
            if not first_fixed_versions:
                continue

            packages = packages_by_layer.setdefault(task.layer, {})
            tasks_by_layer.setdefault(task.layer, []).append(task)
            strategies = {
                record.vulnerability_id: record.strategy
                for record in task.records.values()
                if record.vulnerability_id in first_fixed_versions
            }
            package = packages.get(task.name)
            if package is None:
                packages[task.name] = LayerPackageVersion(
                    recipe=task.name,
                    current_version=task.current_version,
                    first_fixed_versions=first_fixed_versions,
                    strategies=strategies,
                )
            else:
                if package.current_version != task.current_version:
                    raise ValueError(
                        f"Conflicting package versions for layer {task.layer} "
                        f"and recipe {task.name}"
                    )
                package.first_fixed_versions.update(first_fixed_versions)
                package.strategies.update(strategies)

        records_dir = records_directory(self.config, self.workspace)
        layer_tasks = []
        for layer, packages in sorted(packages_by_layer.items()):
            try:
                remediation_record = self._load_layer_record(layer, records_dir)
            except DuplicateLayerRecordError as error:
                self.logger.warning("Skipping layer %s: %s", layer, error)
                continue
            if remediation_record is not None:
                required_findings = {
                    vulnerability_id
                    for package in packages.values()
                    for vulnerability_id in package.first_fixed_versions
                }
                if not required_findings.intersection(
                    remediation_record.affected_vulnerabilities
                ):
                    remediation_record = None
            layer_tasks.append(
                LayerRemediationTask(
                    name=layer,
                    packages=list(packages.values()),
                    remediation_record=remediation_record,
                    package_tasks=tasks_by_layer[layer],
                )
            )
        return layer_tasks

    def _load_layer_record(
        self,
        layer: str,
        records_dir: Path,
    ) -> LayerRemediationRecord | None:
        """Load an existing remediation record for a source layer.

        Args:
            layer: Source layer name.
            records_dir: Remediation-record directory relative to the workspace.

        Returns:
            The matching layer record, or ``None`` if none exists.

        Raises:
            DuplicateLayerRecordError: If several record files exist for the layer.
            ValueError: If the record payload is invalid or unrecognized.
        """
        record_stem = f"layer-{quote(layer, safe='')}"
        paths = [
            self.workspace / records_dir / f"{record_stem}{suffix}"
            for suffix in (".yaml", ".yml")
        ]
        existing = [candidate for candidate in paths if candidate.exists()]
        if not existing:
            return None
        if len(existing) > 1:
            raise DuplicateLayerRecordError(
                "duplicate layer records need manual resolution: "
                + ", ".join(path.name for path in existing)
            )
        path = existing[0]
        payload = load_record_payload(path)
        return layer_record_from_payload(payload, path.relative_to(self.workspace))
