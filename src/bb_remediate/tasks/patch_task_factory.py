"""Builds package patch tasks from approved remediation records.

A task is created only for an affected record that still matches the SBOM.
"""

from __future__ import annotations

import logging
from pathlib import Path

from bb_remediate.assessment.remediation_records import (
    REMEDIATION_RECORD_SUFFIXES,
    RemediationRecord,
    load_record_payload,
    package_record_from_payload,
    records_directory,
)
from bb_remediate.diagnostics import traced
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.tasks.spdx import load_sbom_findings
from bb_remediate.workflow_config import WorkflowConfig


@traced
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
            finding_key = (record.layer, record.recipe, record.vulnerability_id)
            if record.assessment_status != "affected":
                continue
            if record.strategy is None:
                self.logger.warning(
                    "Skipping affected remediation record without a strategy: "
                    "%s/%s (%s); resolve manually",
                    record.layer,
                    record.recipe,
                    record.vulnerability_id,
                )
                continue
            finding = findings.get(finding_key)
            if finding is None:
                continue
            if not self._version_matches(record, finding.current_version):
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

    def _version_matches(self, record: RemediationRecord, current_version: str) -> bool:
        if not record.current_version or not current_version:
            self.logger.warning(
                "Skipping remediation record with a missing package version: "
                "%s/%s (%s)",
                record.layer,
                record.recipe,
                record.vulnerability_id,
            )
            return False
        if record.current_version != current_version:
            self.logger.warning(
                "Skipping stale remediation record for %s/%s (%s): "
                "assessed %s, current %s",
                record.layer,
                record.recipe,
                record.vulnerability_id,
                record.current_version,
                current_version,
            )
            return False
        return True

    def _unambiguous_records(self, directory: Path) -> list[RemediationRecord]:
        """Load package records, dropping findings recorded more than once.

        Args:
            directory: Absolute remediation-record directory.

        Returns:
            Records whose vulnerability ID appears in exactly one file, across
            all layers and recipes.
        """
        paths = sorted(
            path
            for path in directory.iterdir()
            if (path.is_file() or path.is_symlink())
            and path.suffix.lower() in REMEDIATION_RECORD_SUFFIXES
        )
        grouped: dict[str, list[tuple[Path, RemediationRecord]]] = {}
        for path in paths:
            if path.is_symlink():
                raise ValueError(f"Remediation record is a symlink: {path}")
            payload = load_record_payload(path)
            if not isinstance(payload, dict) or "vulnerability_id" not in payload:
                continue
            record = package_record_from_payload(
                payload,
                path.relative_to(self.workspace),
            )
            grouped.setdefault(record.vulnerability_id, []).append((path, record))

        unique = []
        for vulnerability_id, records in grouped.items():
            if len(records) > 1:
                self.logger.warning(
                    "Skipping %s: duplicate remediation records need "
                    "manual resolution: %s",
                    vulnerability_id,
                    ", ".join(path.name for path, _ in records),
                )
                continue
            unique.append(records[0][1])
        return unique
