"""Builds package patch tasks from approved remediation records.

A task is created only for an affected record that still matches the SBOM.
"""

from __future__ import annotations

import logging
from pathlib import Path

from bb_remediate.assessment.remediation_records import (
    RemediationRecord,
    REMEDIATION_RECORD_SUFFIXES,
    load_record_payload,
    package_record_from_payload,
    records_directory,
)
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.tasks.spdx import load_sbom_findings
from bb_remediate.workflow_config import WorkflowConfig


class PatchTaskFactory:
    """Build patch tasks from approved records that still match the SBOM."""

    def __init__(self, config: WorkflowConfig, workspace: Path) -> None:
        """Initialize the factory for a workspace.

        Args:
            config: Workflow configuration, including the SBOM path.
            workspace: Workspace root containing approved remediation records.
        """
        self.config = config
        self.workspace = Path(workspace).resolve()
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def create_patch_tasks(self) -> list[PackageRemediationTask]:
        """Create patch tasks from approved records that match the SBOM.

        Returns:
            Package patch tasks grouped by layer and recipe.

        Raises:
            ValueError: If records for one recipe report conflicting versions.
        """
        findings = {
            (finding.layer, finding.recipe, finding.vulnerability_id): finding
            for finding in load_sbom_findings(self.config.sbom_path)
        }
        directory = self.workspace / records_directory(self.config, self.workspace)
        if not directory.exists():
            return []

        tasks: dict[tuple[str, str], PackageRemediationTask] = {}
        for record in self._unambiguous_records(directory):
            if record.assessment_status != "affected":
                continue
            finding_key = (record.layer, record.recipe, record.vulnerability_id)
            finding = findings.get(finding_key)
            if finding is None:
                continue
            if not record.current_version or not finding.current_version:
                self.logger.warning(
                    "Skipping remediation record with a missing package version: "
                    "%s/%s (%s)",
                    record.layer,
                    record.recipe,
                    record.vulnerability_id,
                )
                continue
            if record.current_version != finding.current_version:
                self.logger.warning(
                    "Skipping stale remediation record for %s/%s (%s): "
                    "assessed %s, current %s",
                    record.layer,
                    record.recipe,
                    record.vulnerability_id,
                    record.current_version,
                    finding.current_version,
                )
                continue

            task_key = (record.layer, record.recipe)
            task = tasks.get(task_key)
            if task is None:
                task = PackageRemediationTask(
                    name=record.recipe,
                    layer=record.layer,
                    current_version=record.current_version or finding.current_version,
                    records={},
                )
                tasks[task_key] = task
            elif task.current_version != record.current_version:
                raise ValueError(
                    f"Remediation records for {record.layer}/{record.recipe} "
                    "contain conflicting package versions"
                )
            task.records[record.vulnerability_id] = record

        return list(tasks.values())

    def _unambiguous_records(self, directory: Path) -> list[RemediationRecord]:
        """Load package records, dropping findings recorded more than once.

        Args:
            directory: Absolute remediation-record directory.

        Returns:
            Records whose finding key appears in exactly one file.
        """
        paths = sorted(
            path
            for path in directory.iterdir()
            if path.is_file() and path.suffix.lower() in REMEDIATION_RECORD_SUFFIXES
        )
        grouped: dict[tuple[str, str, str], list[tuple[Path, RemediationRecord]]] = {}
        for path in paths:
            payload = load_record_payload(path)
            if not isinstance(payload, dict) or "vulnerability_id" not in payload:
                continue
            record = package_record_from_payload(
                payload,
                path.relative_to(self.workspace),
            )
            key = (record.layer, record.recipe, record.vulnerability_id)
            grouped.setdefault(key, []).append((path, record))

        unique = []
        for (layer, recipe, vulnerability_id), records in grouped.items():
            if len(records) > 1:
                self.logger.warning(
                    "Skipping %s/%s (%s): duplicate remediation records need "
                    "manual resolution: %s",
                    layer,
                    recipe,
                    vulnerability_id,
                    ", ".join(path.name for path, _ in records),
                )
                continue
            unique.append(records[0][1])
        return unique
