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
from bb_remediate.diagnostics import traced
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


class DuplicateLayerRecordError(ValueError):
    """Raised when one layer has several remediation record files."""


@traced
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
        tasks_by_layer: dict[str, list[PackageRemediationTask]] = {}
        versions: dict[tuple[str, str], str] = {}
        findings: set[tuple[str, str, str]] = set()
        for task in package_tasks:
            records = task.get_revision_records()
            if not records:
                continue
            key = (task.layer, task.name)
            if key in versions and versions[key] != task.current_version:
                raise ValueError(
                    f"Conflicting package versions for layer {task.layer} "
                    f"and recipe {task.name}"
                )
            versions[key] = task.current_version
            for finding, record in records.items():
                identity = (task.layer, task.name, finding)
                if (
                    identity in findings
                    or record.recipe != task.name
                    or record.layer != task.layer
                    or record.vulnerability_id != finding
                ):
                    raise ValueError(f"Ambiguous or mismatched record: {identity}")
                findings.add(identity)
            tasks_by_layer.setdefault(task.layer, []).append(task)

        records_dir = records_directory(self.config, self.workspace)
        layer_tasks = []
        for layer, packages in sorted(tasks_by_layer.items()):
            try:
                remediation_record = self._load_layer_record(layer, records_dir)
            except DuplicateLayerRecordError as error:
                self.logger.warning("Skipping layer %s: %s", layer, error)
                continue
            if remediation_record is not None:
                required_findings = {
                    vulnerability_id
                    for package in packages
                    for vulnerability_id in package.get_revision_records()
                }
                if not required_findings.intersection(
                    remediation_record.affected_vulnerabilities
                ):
                    remediation_record = None
            layer_tasks.append(
                LayerRemediationTask(
                    name=layer,
                    remediation_record=remediation_record,
                    package_tasks=packages,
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
