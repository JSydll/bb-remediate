"""Assess package findings and layer revisions, and persist their proposals.

Package findings are assessed concurrently; assessment records are serialized
into the task workspace for review and commit.
"""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.assessment import AssessmentAgent
from bb_remediate.assessment.layer_assessor import LayerAssessor
from bb_remediate.assessment.remediation_records import (
    RemediationRecord,
    load_record_payload,
    package_record_from_payload,
    persist_records,
    records_directory,
)
from bb_remediate.diagnostics import traced
from bb_remediate.patching import RemediationRecordChange
from bb_remediate.tasks import LayerRemediationTask, PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig
from bb_remediate.workspace import Workspace


@traced
class AssessmentEngine:
    """Assess remediation tasks and persist their resulting proposals.

    Args:
        assessment_agent: Agent for package findings.
        config: Product paths, record location, and concurrency settings.
        layer_assessor: Collaborator for deterministic layer evidence.

    Package and layer proposals are added to the supplied tasks. Persisted
    records are written beneath the configured remediation-records directory.
    """

    def __init__(
        self,
        assessment_agent: AssessmentAgent,
        config: WorkflowConfig,
        *,
        layer_assessor: LayerAssessor,
    ) -> None:
        """Create an assessment coordinator.

        Args:
            assessment_agent: Agent for package findings.
            config: Product context and concurrency settings.
            layer_assessor: Collaborator for deterministic layer evidence.

        Raises:
            ValueError: If ``max_workers`` is not positive.
        """
        if config.max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        self.assessment_agent = assessment_agent
        self.config = config
        self.layer_assessor = layer_assessor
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

    def persist_updated_package_records(
        self,
        changes: tuple[RemediationRecordChange, ...],
        base_commit: str,
        workspace: Path,
        git: GitClient,
    ) -> list[Path] | None:
        """Apply proposed edits only to records unchanged since their Git base.

        Args:
            changes: Record edits proposed by a patcher.
            base_commit: Commit from which the approved records were loaded.
            workspace: Clean review workspace based on remote main.
            git: Git adapter used to read the approved record contents.

        Returns:
            Written paths, or ``None`` if validation or persistence fails.
        """
        try:
            review_config = self._find_workspace_and_get_config()
            directory = records_directory(review_config, workspace)
            records = self._prepare_remediation_records(
                changes, base_commit, workspace, directory, git
            )
        except (OSError, RuntimeError, ValueError) as error:
            self.logger.error("Unable to persist reassessment: %s", error)
            return None
        return persist_records(review_config, workspace, records, self.logger)

    def _find_workspace_and_get_config(self) -> WorkflowConfig:
        directory: Path | None = self.config.remediation_records_dir
        if directory.is_absolute():
            directory = next(
                (
                    directory.resolve().relative_to(root.resolve())
                    for root in self.config.workspace_roots
                    if directory.resolve().is_relative_to(root.resolve())
                ),
                None,
            )
            if directory is None:
                raise ValueError("Record directory is outside configured workspaces")
        return replace(self.config, remediation_records_dir=directory)

    def _prepare_remediation_records(
        self,
        changes: tuple[RemediationRecordChange, ...],
        base_commit: str,
        workspace: Path,
        directory: Path,
        git: GitClient,
    ) -> list[tuple[RemediationRecord, str]]:
        if not base_commit or not changes:
            raise ValueError("Missing record base commit or proposed changes")
        records = []
        seen_paths: set[Path] = set()
        for change in changes:
            path = change.path
            if (
                path is None
                or path.is_absolute()
                or path.parent != directory
                or (workspace / path).is_symlink()
                or path in seen_paths
            ):
                raise ValueError(
                    f"Invalid or duplicate record path for {change.vulnerability_id}"
                )
            seen_paths.add(path)
            record = self._get_updated_remediation_record(
                change, path, base_commit, workspace, git
            )
            records.append((record, path.name))
        return records

    @staticmethod
    def _get_updated_remediation_record(
        change: RemediationRecordChange,
        path: Path,
        base_commit: str,
        workspace: Path,
        git: GitClient,
    ) -> RemediationRecord:
        if git.read_file_at_ref(workspace, base_commit, path) != (
            workspace / path
        ).read_text(encoding="utf-8"):
            raise ValueError(f"Record changed since assessment: {path}")
        existing = package_record_from_payload(
            load_record_payload(workspace / path), path
        )
        if (
            existing.recipe != change.recipe
            or existing.layer != change.layer
            or existing.vulnerability_id != change.vulnerability_id
        ):
            raise ValueError(
                f"Missing, stale, or mismatched record for {change.vulnerability_id}"
            )
        if change.first_fixed_version is not None:
            existing.first_fixed_version = change.first_fixed_version
        if change.strategy is not None:
            existing.strategy = change.strategy
        existing.recommendation_rationale = "\n".join(
            filter(None, (existing.recommendation_rationale, change.reason))
        )
        return existing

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
            The workspace-relative path of the written record, or ``None`` if
            the proposal is missing or cannot be persisted.
        """
        record = task.remediation_record
        if record is None:
            self.logger.error(
                "Missing layer record for %s; resolve manually", task.name
            )
            return None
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

    def assess_layers(
        self,
        tasks: list[LayerRemediationTask],
        get_workspace: Callable[[LayerRemediationTask], Workspace],
    ) -> bool:
        """Assess proposed shared layer revision updates.

        Args:
            tasks: Layer remediation tasks containing candidate revisions.
            get_workspace: Resolver for each task's prepared workspace.

        Returns:
            ``True`` if all layer assessments succeed, otherwise ``False``.
        """
        if not tasks:
            return True
        with ThreadPoolExecutor(max_workers=self.config.max_workers) as executor:
            results = list(
                executor.map(
                    lambda task: self._assess_layer(task, get_workspace(task)),
                    tasks,
                )
            )
        return all(results)

    def _assess_layer(
        self,
        task: LayerRemediationTask,
        workspace: Workspace,
    ) -> bool:
        try:
            return self.layer_assessor.assess(task, workspace)
        except (RuntimeError, ValueError) as error:
            task.remediation_record = None
            self.logger.warning(
                "Skipping layer %s for manual resolution: %s",
                task.name,
                error,
            )
            return True
        except (OSError, TypeError) as error:
            self.logger.error("Unable to assess layer %s: %s", task.name, error)
            return False
