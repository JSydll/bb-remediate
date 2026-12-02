"""Assess package findings and layer revisions, and persist their proposals.

Package findings are assessed concurrently; assessment records are serialized
into the task workspace for review and commit.
"""

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote

from bb_remediate import (
    LayerRemediationRecord,
    LayerRemediationTask,
    PackageRemediationTask,
    RemediationRecord,
)
from bb_remediate.assessment import AssessmentAgent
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
        records = [
            (
                record,
                f"{quote(task.name, safe='')}-{quote(record.vulnerability_id, safe='')}.json",
            )
            for record in task.records.values()
        ]
        return self._persist_records(workspace, records)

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
        filename = f"layer-{quote(task.name, safe='')}.json"
        return self._persist_records(workspace, [(record, filename)])

    def _persist_records(
        self,
        workspace: Path,
        records: list[tuple[RemediationRecord | LayerRemediationRecord, str]],
    ) -> list[Path] | None:
        workspace_root = workspace.resolve()
        records_dir = self.config.remediation_records_dir
        if not records_dir.is_absolute():
            records_dir = workspace_root / records_dir
        records_dir = records_dir.resolve()
        try:
            relative_dir = records_dir.relative_to(workspace_root)
        except ValueError:
            self.logger.error(
                "Remediation records directory must be inside workspace %s",
                workspace,
            )
            return None

        serialized_records = []
        for record, filename in records:
            relative_path = relative_dir / filename
            payload = asdict(record)
            payload["source_path"] = relative_path.as_posix()
            try:
                contents = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            except TypeError as error:
                self.logger.error("Unable to serialize remediation record: %s", error)
                return None
            serialized_records.append((record, relative_path, contents))

        paths = []
        try:
            records_dir.mkdir(parents=True, exist_ok=True)
            for record, relative_path, contents in serialized_records:
                (workspace_root / relative_path).write_text(
                    contents,
                    encoding="utf-8",
                )
                record.source_path = relative_path
                paths.append(relative_path)
        except OSError as error:
            self.logger.error("Unable to persist remediation records: %s", error)
            return None
        return paths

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
