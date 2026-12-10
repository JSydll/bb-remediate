"""VulnScout-backed package assessment."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from bb_remediate.adapters.vulnscout.worker import (
    VulnScoutAssessmentResult,
)
from bb_remediate.adapters.vulnscout.worker_pool import VulnScoutWorkerPool
from bb_remediate.assessment import AssessmentAgent
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import get_default_strategy
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig, patch_strategy_names

_VALID_STATUSES = {"affected", "not_affected", "under_investigation"}


class VulnScoutAgent(AssessmentAgent):
    """Assess package findings through a bounded pool of VulnScout workers.

    Args:
        config: Workflow and AI-provider configuration.

    The pool size follows ``config.max_workers``. Each worker has a stable
    ID and private cache, and each package task borrows one worker for the
    duration of its assessment.
    """

    def __init__(
        self,
        config: WorkflowConfig,
    ) -> None:
        """Create an agent that uses the configured VulnScout workers.

        Args:
            config: Workflow and AI-provider configuration.
        """
        self.config = config
        self.worker_factory = VulnScoutWorkerPool(config)

    def assess(self, task: PackageRemediationTask) -> bool:
        """Assess one package and record each finding's assessment status.

        Each record is retained and receives the status reported by VulnScout,
        a strategy selected from the fixed-version evidence and enabled
        strategy priority, and available rationale and impact context.

        Args:
            task: Package and vulnerability findings to assess.

        Returns:
            ``True`` when the assessment completes, including when no findings
            remain actionable.

        Raises:
            RuntimeError: If the worker cannot complete the assessment.
            TypeError: If the worker returns malformed assessment data.
            ValueError: If the report omits a requested finding or contains an
                unsupported assessment status.
        """
        if not task.records:
            return True

        with self.worker_factory.acquire() as worker:
            result = worker.run_assessment(self._assessment_arguments(task))
        self._apply_assessments(task, result, self.config)
        return True

    @staticmethod
    def _assessment_arguments(task: PackageRemediationTask) -> list[str]:
        arguments = ["--ai-assess"]
        for record in task.records.values():
            arguments.extend(["--cve", record.vulnerability_id])
        arguments.append("--json")
        return arguments

    @classmethod
    def _apply_assessments(
        cls,
        task: PackageRemediationTask,
        result: VulnScoutAssessmentResult,
        config: WorkflowConfig,
    ) -> None:
        assessment_ids = cls._assessment_ids_by_vulnerability(
            result.report,
            package_name=task.name,
        )
        fixed_versions = cls._fixed_versions_by_vulnerability(result.report)
        assessed_records: dict[str, tuple[RemediationRecord, Mapping[str, Any]]] = {}
        for key, record in task.records.items():
            ids = assessment_ids.get(record.vulnerability_id)
            if not ids:
                raise ValueError(
                    f"VulnScout report has no assessment for {record.vulnerability_id}"
                )
            if len(ids) != 1:
                raise ValueError(
                    f"VulnScout returned multiple assessments for "
                    f"{record.vulnerability_id}"
                )
            assessment = result.assessments.get(ids[0])
            if not isinstance(assessment, Mapping):
                raise TypeError(f"VulnScout assessment {ids[0]} must be an object")
            status = assessment.get("status")
            if not isinstance(status, str):
                raise TypeError(
                    f"VulnScout status for {record.vulnerability_id} must be a string"
                )
            if status not in _VALID_STATUSES:
                raise ValueError(
                    f"Unsupported VulnScout status for {record.vulnerability_id}: "
                    f"{status!r}"
                )
            assessed_records[key] = (record, assessment)

        updates: list[
            tuple[RemediationRecord, str, str | None, str, str | None, str]
        ] = []
        for record, assessment in assessed_records.values():
            status = assessment["status"]
            fixed_version = fixed_versions.get(record.vulnerability_id, "")
            rationale = cls._format_rationale(assessment)
            impact = assessment.get("impact_statement")
            if impact is not None and not isinstance(impact, str):
                raise TypeError("VulnScout impact_statement must be a string")
            strategy = None
            if status == "affected":
                strategy = get_default_strategy(
                    has_fixed_version=bool(fixed_version),
                    layer=record.layer,
                    config=config.patcher_config,
                    known_strategies=patch_strategy_names(),
                )
                if strategy is None:
                    raise ValueError(
                        "No enabled remediation strategy is available for "
                        f"{record.vulnerability_id} in layer {record.layer}"
                    )
                rationale = "\n".join(
                    value
                    for value in (
                        rationale,
                        f"Default strategy selected by priority: {strategy}.",
                    )
                    if value
                )
            updates.append(
                (record, rationale, impact, status, strategy, fixed_version)
            )

        for record, rationale, impact, status, strategy, fixed_version in updates:
            if rationale:
                record.recommendation_rationale = rationale
            if impact:
                record.threat_model_context = impact
            record.assessment_status = status
            record.first_fixed_version = fixed_version
            if strategy is not None:
                record.strategy = strategy

    @staticmethod
    def _fixed_versions_by_vulnerability(
        report: Mapping[str, Any],
    ) -> dict[str, str]:
        """Return unambiguous fixed-version evidence from VulnScout results.

        A vulnerability with missing, malformed, or multiple fixing versions
        is treated as having no known fix.
        """
        results = report.get("results")
        if not isinstance(results, list):
            return {}
        fixed_versions: dict[str, str] = {}
        for item in results:
            if not isinstance(item, Mapping):
                continue
            vulnerability_id = item.get("id")
            fix = item.get("fix")
            versions = fix.get("versions_fixing") if isinstance(fix, Mapping) else None
            if (
                not isinstance(vulnerability_id, str)
                or not isinstance(versions, list)
                or len(versions) != 1
                or not isinstance(versions[0], str)
                or not versions[0].strip()
            ):
                continue
            fixed_versions[vulnerability_id] = versions[0].strip()
        return fixed_versions

    @staticmethod
    def _assessment_ids_by_vulnerability(
        report: Mapping[str, Any],
        *,
        package_name: str,
    ) -> dict[str, list[str]]:
        results = report.get("results")
        if not isinstance(results, list):
            raise TypeError("VulnScout report must contain a results list")

        ids_by_vulnerability: dict[str, list[str]] = {}
        for item in results:
            if not isinstance(item, Mapping):
                raise TypeError("VulnScout report results must be objects")
            vulnerability_id = item.get("id")
            if not isinstance(vulnerability_id, str):
                raise TypeError("VulnScout report result IDs must be strings")
            targets = item.get("targets")
            if not isinstance(targets, list):
                raise TypeError(
                    f"VulnScout targets for {vulnerability_id} must be a list"
                )
            assessment_ids: list[str] = []
            has_package_targets = any(
                isinstance(target, Mapping) and "package" in target
                for target in targets
            )
            for target in targets:
                if not isinstance(target, Mapping):
                    raise TypeError("VulnScout report targets must be objects")
                target_package = target.get("package")
                if target_package is not None and not isinstance(target_package, str):
                    raise TypeError("VulnScout target package names must be strings")
                if has_package_targets and target_package != package_name:
                    continue
                if not has_package_targets and len(targets) > 1:
                    raise ValueError(
                        f"VulnScout targets for {vulnerability_id} cannot be "
                        "matched to a package"
                    )
                target_ids = target.get("assessment_ids")
                if not isinstance(target_ids, list) or not all(
                    isinstance(value, str) and value for value in target_ids
                ):
                    raise TypeError(
                        f"VulnScout assessment IDs for {vulnerability_id} "
                        "must be non-empty strings"
                    )
                for assessment_id in target_ids:
                    if assessment_id not in assessment_ids:
                        assessment_ids.append(assessment_id)
            ids_by_vulnerability[vulnerability_id] = assessment_ids
        return ids_by_vulnerability

    @staticmethod
    def _format_rationale(assessment: Mapping[str, Any]) -> str:
        details: list[str] = []
        for field in ("justification", "status_notes", "workaround", "responses"):
            value = assessment.get(field)
            if value is None or value == "":
                continue
            if isinstance(value, str):
                rendered = value
            else:
                rendered = json.dumps(value, ensure_ascii=False, sort_keys=True)
            details.append(f"{field.replace('_', ' ').capitalize()}: {rendered}")
        return "\n".join(details)
