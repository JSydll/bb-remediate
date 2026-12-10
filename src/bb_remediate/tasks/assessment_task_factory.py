"""Creates package assessment work without duplicate open proposals.

Needs an SBOM, workspace branches, and pull-request state to determine which
findings still require assessment.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from bb_remediate import ASSESSMENT_BRANCH_PREFIX
from bb_remediate.adapters.pullrequest_backend import PullRequestBackend
from bb_remediate.assessment.remediation_records import (
    REMEDIATION_RECORD_SUFFIXES,
    RemediationRecord,
    layer_record_from_payload,
    load_record_contents,
    package_record_from_payload,
    records_directory,
)
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.tasks.spdx import load_sbom_findings
from bb_remediate.workflow_config import WorkflowConfig

if TYPE_CHECKING:
    from bb_remediate.workspace_manager import WorkspaceManager


class AssessmentTaskFactory:
    """Build package assessment tasks for findings without an open proposal."""

    def __init__(
        self,
        config: WorkflowConfig,
        workspace_manager: WorkspaceManager,
        pull_request_backend: PullRequestBackend,
    ) -> None:
        """Initialize the factory with workflow and repository dependencies.

        Args:
            config: Workflow configuration, including the SBOM path and workspaces.
            workspace_manager: Manager used to inspect assessment branches.
            pull_request_backend: Backend used to discover open assessment pull requests.
        """
        self.config = config
        self.workspace_manager = workspace_manager
        self.pull_request_backend = pull_request_backend
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    def create_assessment_tasks(self) -> list[PackageRemediationTask]:
        """Create package assessment tasks for findings without open proposals.

        Returns:
            Assessment tasks grouped by layer and recipe.

        Raises:
            ValueError: If the SBOM contains conflicting versions for one recipe.
            RuntimeError: If an open assessment branch cannot be fetched.
        """
        findings = load_sbom_findings(self.config.sbom_path)
        proposed_package_findings, proposed_layer_findings = self._proposed_findings()
        tasks: dict[tuple[str, str], PackageRemediationTask] = {}

        for finding in findings:
            package_key = (
                finding.layer,
                finding.recipe,
                finding.vulnerability_id,
            )
            if (
                package_key in proposed_package_findings
                or (finding.layer, finding.vulnerability_id) in proposed_layer_findings
            ):
                continue

            task_key = (finding.layer, finding.recipe)
            task = tasks.get(task_key)
            if task is None:
                task = PackageRemediationTask(
                    name=finding.recipe,
                    layer=finding.layer,
                    current_version=finding.current_version,
                    records={},
                )
                tasks[task_key] = task
            elif task.current_version != finding.current_version:
                raise ValueError(
                    "SPDX SBOM reports conflicting versions for "
                    f"{finding.layer}/{finding.recipe}"
                )

            task.records[finding.vulnerability_id] = RemediationRecord(
                vulnerability_id=finding.vulnerability_id,
                recipe=finding.recipe,
                layer=finding.layer,
                current_version=finding.current_version,
                first_fixed_version="",
                summary=finding.summary,
                affected_sources=finding.affected_sources,
                recommendation_rationale="",
                threat_model_context="",
                strategy="",
                severity="",
            )

        return list(tasks.values())

    def _proposed_findings(
        self,
    ) -> tuple[set[tuple[str, str, str]], set[tuple[str, str]]]:
        """Find package and layer findings covered by existing proposals.

        Returns:
            A pair of sets containing proposed package findings and layer findings.

        Raises:
            RuntimeError: If an open assessment branch cannot be fetched.
            ValueError: If an existing remediation record is unrecognized.
        """
        git = self.workspace_manager.git
        integration_workspace = Path(self.workspace_manager.integration_workspace)
        branch_locations: dict[str, tuple[Path, str]] = {}
        for branch in git.list_remote_branches(
            integration_workspace,
            ASSESSMENT_BRANCH_PREFIX,
        ):
            branch_locations[branch] = (integration_workspace, f"origin/{branch}")

        open_pull_requests = self.pull_request_backend.list_open(
            integration_workspace,
            ASSESSMENT_BRANCH_PREFIX,
        )
        for pull_request, branch in open_pull_requests.items():
            if not branch.startswith(ASSESSMENT_BRANCH_PREFIX):
                self.logger.warning(
                    "Ignoring unexpected assessment branch %s from %s",
                    branch,
                    pull_request,
                )
                continue
            if not git.fetch_branch(integration_workspace, branch):
                raise RuntimeError(
                    "Unable to fetch open assessment branch "
                    f"{branch} from {pull_request}"
                )
            branch_locations[branch] = (
                integration_workspace,
                f"origin/{branch}",
            )

        package_findings: set[tuple[str, str, str]] = set()
        layer_findings: set[tuple[str, str]] = set()
        relative_records_dir = records_directory(self.config, integration_workspace)
        for record_path in git.list_files_at_ref(
            integration_workspace,
            self.config.main_branch,
            relative_records_dir,
        ):
            if record_path.suffix.lower() not in REMEDIATION_RECORD_SUFFIXES:
                continue
            contents = git.read_file_at_ref(
                integration_workspace,
                self.config.main_branch,
                record_path,
            )
            _collect_record_findings(
                load_record_contents(contents, record_path),
                record_path,
                package_findings,
                layer_findings,
            )
        for branch, (workspace, reference) in sorted(branch_locations.items()):
            relative_records_dir = records_directory(self.config, workspace)
            for record_path in git.list_files_at_ref(
                workspace,
                reference,
                relative_records_dir,
            ):
                if record_path.suffix.lower() not in REMEDIATION_RECORD_SUFFIXES:
                    continue
                contents = git.read_file_at_ref(workspace, reference, record_path)
                payload = load_record_contents(contents, record_path)
                _collect_record_findings(
                    payload,
                    record_path,
                    package_findings,
                    layer_findings,
                )

        return package_findings, layer_findings


def _collect_record_findings(
    payload: object,
    record_path: Path,
    package_findings: set[tuple[str, str, str]],
    layer_findings: set[tuple[str, str]],
) -> None:
    """Collect package or layer findings represented by a remediation record.

    Args:
        payload: Parsed remediation-record payload.
        record_path: Path used for reporting and relative reference values.
        package_findings: Set populated with package finding keys.
        layer_findings: Set populated with layer and vulnerability keys.

    Raises:
        ValueError: If the payload is not a recognized remediation record.
    """
    if isinstance(payload, dict) and "vulnerability_id" in payload:
        record = package_record_from_payload(payload, record_path)
        package_findings.add((record.layer, record.recipe, record.vulnerability_id))
        return
    if isinstance(payload, dict) and "affected_vulnerabilities" in payload:
        record = layer_record_from_payload(payload, record_path)
        layer_findings.update(
            (record.layer, vulnerability_id)
            for vulnerability_id in record.affected_vulnerabilities
        )
        return
    raise ValueError(f"Unrecognized remediation record in {record_path}")
