"""Assess package findings and layer revisions, and persist their proposals.

Package findings are assessed concurrently; assessment records are serialized
into the task workspace for review and commit.
"""

import logging
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

from bb_remediate.assessment import AssessmentAgent
from bb_remediate.assessment.remediation_records import (
    persist_records,
)
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig


class AssessmentEngine:
    """Assess remediation tasks and persist their resulting proposals.

    Args:
        assessment_agent: Agent for package findings.
        config: Product paths, record location, and concurrency settings.

    Package and layer proposals are added to the supplied tasks. Persisted
    records are written beneath the configured remediation-records directory.
    """

    def __init__(
        self, assessment_agent: AssessmentAgent, config: WorkflowConfig
    ) -> None:
        """Create an assessment coordinator.

        Args:
            assessment_agent: Agent for package findings.
            config: Product context and concurrency settings.

        Raises:
            ValueError: If ``max_workers`` is not positive.
        """
        if config.max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        self.assessment_agent = assessment_agent
        self.config = config
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def persist_package_records(
        self,
        task: PackageRemediationTask,
        workspace: Path,
    ) -> list[Path] | None:
        """Persist a package task's records in the caller's checked-out branch.

        Args:
            task: Package task whose remediation records will be written.
            workspace: Root of the checked-out task workspace.

        Returns:
            Workspace-relative paths for the written records, or ``None`` if
            the records cannot be serialized or persisted. An empty list is
            returned when the task has no records.
        """
        records = []
        for finding, record in task.records.items():
            if (
                record.recipe != task.name
                or record.layer != task.layer
                or record.vulnerability_id != finding
            ):
                self.logger.error(
                    "Mismatched package record for %s; resolve manually", finding
                )
                return None
            records.append(
                (
                    record,
                    f"{quote(task.name, safe='')}-{quote(record.vulnerability_id, safe='')}.yaml",
                )
            )
        return persist_records(self.config, workspace, records, self.logger)

    def persist_reassessment_records(
        self, task: PackageRemediationTask, workspace: Path
    ) -> list[Path] | None:
        """Update only fixed versions in existing records for reassessment.

        Args:
            task: Package task with original and revised versions.
            workspace: Clean review workspace based on remote main.

        Returns:
            Paths written, or ``None`` if validation or persistence fails.
        """
        from bb_remediate.assessment.remediation_records import (
            load_record_payload,
            package_record_from_payload,
            records_directory,
        )

        try:
            directory = records_directory(self.config, workspace)
            records = []
            seen_paths: set[Path] = set()
            for finding, original in task.fixed_version_review_originals.items():
                record = task.records[finding]
                path = record.source_path
                if (
                    path is None
                    or path.is_absolute()
                    or path.parent != directory
                    or (workspace / path).is_symlink()
                ):
                    raise ValueError(f"Invalid record path for {finding}")
                if path in seen_paths:
                    raise ValueError(f"Duplicate record path for {finding}")
                seen_paths.add(path)
                existing = package_record_from_payload(
                    load_record_payload(workspace / path), path
                )
                if (
                    existing.recipe != task.name
                    or existing.layer != task.layer
                    or existing.vulnerability_id != finding
                    or existing.first_fixed_version != original
                    or existing.source_path != path
                ):
                    raise ValueError(f"Missing, stale, or mismatched record for {finding}")
                existing.first_fixed_version = record.first_fixed_version
                records.append((existing, path.name))
        except (KeyError, OSError, ValueError) as error:
            self.logger.error("Unable to persist reassessment: %s", error)
            return None
        return persist_records(self.config, workspace, records, self.logger)

    def persist_layer_record(
        self,
        task: LayerRemediationTask,
        workspace: Path,
    ) -> list[Path] | None:
        """Persist a layer proposal in the caller's checked-out branch.

        Args:
            task: Layer task whose remediation record will be written.
            workspace: Root of the checked-out task workspace.

        Returns:
            The workspace-relative path of the written record, an empty list
            if the task has no proposal, or ``None`` if it cannot be persisted.
        """
        record = task.remediation_record
        if record is None:
            return []
        if record.layer != task.name:
            self.logger.error(
                "Mismatched layer record for %s; resolve manually", task.name
            )
            return None
        filename = f"layer-{quote(task.name, safe='')}.yaml"
        return persist_records(
            self.config, workspace, [(record, filename)], self.logger
        )

    def assess_packages(self, tasks: list[PackageRemediationTask]) -> bool:
        """Assess pending findings for a collection of package tasks.

        Args:
            tasks: Package tasks to assess independently. Calls may run
                concurrently up to ``config.max_workers``. Findings whose
                ``assessment_status`` is already set are treated as complete
                and are not submitted to the agent.

        Returns:
            ``True`` if every pending assessment succeeds, otherwise
            ``False``. An empty task list succeeds.
        """
        if not tasks:
            return True

        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            results = list(executor.map(self._assess_pending_records, tasks))
        return all(results)

    def _assess_pending_records(self, task: PackageRemediationTask) -> bool:
        """Assess only findings that do not already have a durable status.

        Args:
            task: Package work unit to update.

        Returns:
            ``True`` if no assessment is needed or the agent succeeds.
        """
        pending_records = {
            key: record
            for key, record in task.records.items()
            if record.assessment_status is None
        }
        if not pending_records:
            return True

        pending_task = PackageRemediationTask(
            name=task.name,
            layer=task.layer,
            current_version=task.current_version,
            records=pending_records,
        )
        succeeded = self.assessment_agent.assess(pending_task)
        task.records.update(pending_task.records)
        return succeeded

    def assess_layers(self, tasks: list[LayerRemediationTask]) -> bool:
        """Assess proposed shared layer revision updates.

        Args:
            tasks: Layer remediation tasks containing candidate revisions.

        Returns:
            ``True`` if all layer assessments succeed, otherwise ``False``.
        """
