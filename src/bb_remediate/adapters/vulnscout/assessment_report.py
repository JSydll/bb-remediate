"""Apply and validate assessment data returned by VulnScout."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from packaging.version import InvalidVersion, Version

from bb_remediate.adapters.vulnscout.worker import VulnScoutAssessmentResult
from bb_remediate.assessment.remediation_records import RemediationRecord
from bb_remediate.patching.patcher_config import (
    PatcherStrategy,
    get_default_strategy,
)
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workflow_config import WorkflowConfig, patch_strategy_names

_VALID_STATUSES = {"affected", "not_affected", "under_investigation"}


@dataclass(frozen=True)
class _RecordUpdate:
    record: RemediationRecord
    rationale: str
    impact: str | None
    status: str
    strategy: PatcherStrategy | None
    fixed_version: str


def apply_assessment_report(
    task: PackageRemediationTask,
    result: VulnScoutAssessmentResult,
    config: WorkflowConfig,
) -> None:
    """Validate a VulnScout report and apply its findings to package records.

    Record changes are applied only after the complete report has been
    validated and all proposed updates have been built.

    Args:
        task: Package and vulnerability findings to update.
        result: VulnScout report and its enriched assessments.
        config: Workflow and remediation strategy configuration.

    Raises:
        TypeError: If the report or an assessment contains malformed data.
        ValueError: If the report omits a finding or contains unsupported,
            ambiguous, or mismatched assessment data.
    """
    assessed_records = _assessed_records(task, result)
    updates = [
        _build_record_update(record, assessment, task, config)
        for record, assessment in assessed_records.values()
    ]
    for update in updates:
        _apply_record_update(update)


def _assessed_records(
    task: PackageRemediationTask, result: VulnScoutAssessmentResult
) -> dict[str, tuple[RemediationRecord, Mapping[str, Any]]]:
    assessment_ids = _assessment_ids_by_vulnerability(
        result.report,
        package_name=task.name,
    )
    assessed_records: dict[str, tuple[RemediationRecord, Mapping[str, Any]]] = {}
    for key, record in task.records.items():
        ids = assessment_ids.get(record.vulnerability_id)
        if not ids:
            raise ValueError(
                f"VulnScout report has no assessment for {record.vulnerability_id}"
            )
        if len(ids) != 1:
            raise ValueError(
                f"VulnScout returned multiple assessments for {record.vulnerability_id}"
            )
        assessment = _assessment_for_record(record, result, ids[0])
        assessed_records[key] = (record, assessment)
    return assessed_records


def _assessment_for_record(
    record: RemediationRecord,
    result: VulnScoutAssessmentResult,
    assessment_id: str,
) -> Mapping[str, Any]:
    assessment = result.assessments.get(assessment_id)
    if not isinstance(assessment, Mapping):
        raise TypeError(f"VulnScout assessment {assessment_id} must be an object")
    if assessment.get("vuln_id", record.vulnerability_id) != record.vulnerability_id:
        raise ValueError(
            f"VulnScout assessment {assessment_id} has a mismatched vulnerability"
        )
    status = assessment.get("status")
    if not isinstance(status, str):
        raise TypeError(
            f"VulnScout status for {record.vulnerability_id} must be a string"
        )
    if status not in _VALID_STATUSES:
        raise ValueError(
            f"Unsupported VulnScout status for {record.vulnerability_id}: {status!r}"
        )
    return assessment


def _build_record_update(
    record: RemediationRecord,
    assessment: Mapping[str, Any],
    task: PackageRemediationTask,
    config: WorkflowConfig,
) -> _RecordUpdate:
    status = assessment["status"]
    fixed_version, evidence = _fixed_version(
        assessment, task.name, task.current_version
    )
    rationale = "\n".join(filter(None, (_format_rationale(assessment), evidence)))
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

    return _RecordUpdate(record, rationale, impact, status, strategy, fixed_version)


def _apply_record_update(update: _RecordUpdate) -> None:
    if update.rationale:
        update.record.recommendation_rationale = update.rationale
    if update.impact:
        update.record.threat_model_context = update.impact
    update.record.assessment_status = update.status
    update.record.first_fixed_version = update.fixed_version
    if update.strategy is not None:
        update.record.strategy = update.strategy


def _fixed_version(
    assessment: Mapping[str, Any], package: str, current_version: str
) -> tuple[str, str]:
    version = _osv_fixed_version(assessment, package, current_version)
    if version:
        return version, f"OSV fixed-version candidate: {version}; review before use."
    return _nvd_fixed_version(assessment)


def _osv_fixed_version(
    assessment: Mapping[str, Any], package: str, current_version: str
) -> str:
    targets = assessment.get("targets")
    if not isinstance(targets, list):
        return ""
    matching_targets = [
        target
        for target in targets
        if isinstance(target, Mapping)
        and target.get("package") == f"{package}@{current_version}"
    ]
    if len(matching_targets) != 1:
        return ""
    versions = _osv_candidate_versions(matching_targets[0])
    return _lowest_osv_version(versions)


def _osv_candidate_versions(target: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    evidence = target.get("version_evidence")
    osv = evidence.get("osv") if isinstance(evidence, Mapping) else None
    if not isinstance(osv, Mapping) or osv.get("state") != "available":
        return []
    advisories = osv.get("advisories")
    if not isinstance(advisories, list):
        return []
    return [
        version
        for advisory in advisories
        if isinstance(advisory, Mapping)
        for version in _advisory_fixed_versions(advisory)
    ]


def _advisory_fixed_versions(advisory: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    affected = advisory.get("affected")
    if not isinstance(affected, list):
        return []
    versions: list[tuple[str, str, str]] = []
    for entry in affected:
        if not isinstance(entry, Mapping):
            continue
        metadata = entry.get("package")
        ecosystem = (
            metadata.get("ecosystem", "") if isinstance(metadata, Mapping) else ""
        )
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for version_range in ranges:
            versions.extend(_range_fixed_versions(version_range, ecosystem))
    return versions


def _range_fixed_versions(
    version_range: Any, ecosystem: Any
) -> list[tuple[str, str, str]]:
    if not isinstance(version_range, Mapping) or version_range.get("type") not in (
        "ECOSYSTEM",
        "SEMVER",
    ):
        return []
    events = version_range.get("events")
    if not isinstance(events, list):
        return []
    return [
        (value, str(ecosystem), version_range["type"])
        for event in events
        if isinstance(event, Mapping)
        if isinstance(value := event.get("fixed"), str) and value
    ]


def _nvd_fixed_version(assessment: Mapping[str, Any]) -> tuple[str, str]:
    evidence = assessment.get("version_evidence")
    nvd = evidence.get("nvd") if isinstance(evidence, Mapping) else None
    if not isinstance(nvd, Mapping) or nvd.get("state") != "available":
        return "", ""
    products = nvd.get("constraints_by_product")
    if not isinstance(products, Mapping):
        return "", ""

    candidates: set[tuple[str, str]] = set()
    for constraints in products.values():
        fixes = constraints.get("fix") if isinstance(constraints, Mapping) else None
        if not isinstance(fixes, list):
            continue
        for fix in fixes:
            if not isinstance(fix, str):
                continue
            match = re.fullmatch(r"\s*>=\s*(\?)?\s*([0-9][A-Za-z0-9.+_~-]*)\s*", fix)
            if match:
                candidates.add((match.group(2), fix))
    if len({version for version, _ in candidates}) != 1:
        return "", ""
    version = next(iter(candidates))[0]
    constraints = ", ".join(sorted(fix for _, fix in candidates))
    return version, (
        f"NVD fixed-version candidate from {constraints}; "
        "inferred constraints are not proof of the first fixed release."
    )


def _lowest_osv_version(versions: list[tuple[str, str, str]]) -> str:
    if not versions:
        return ""
    values = {value for value, _, _ in versions}
    if len(values) == 1:
        value = next(iter(values))
        if all(ecosystem == "PyPI" for _, ecosystem, _ in versions):
            try:
                Version(value)
            except InvalidVersion:
                return ""
            return value
        return value if re.fullmatch(r"[0-9][A-Za-z0-9.+_:~-]*", value) else ""
    if len({(ecosystem, kind) for _, ecosystem, kind in versions}) != 1:
        return ""
    try:
        for value, ecosystem, _ in versions:
            if ecosystem != "PyPI" and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
                return ""
            Version(value)
        return min((value for value, _, _ in versions), key=Version)
    except InvalidVersion:
        return ""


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
        ids_by_vulnerability[vulnerability_id] = _assessment_ids_for_result(
            item, vulnerability_id, package_name
        )
    return ids_by_vulnerability


def _assessment_ids_for_result(
    item: Mapping[str, Any], vulnerability_id: str, package_name: str
) -> list[str]:
    targets = item.get("targets")
    if not isinstance(targets, list):
        raise TypeError(f"VulnScout targets for {vulnerability_id} must be a list")
    has_package_targets = any(
        isinstance(target, Mapping) and "package" in target for target in targets
    )
    assessment_ids: list[str] = []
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
        assessment_ids.extend(
            _target_assessment_ids(target, vulnerability_id, assessment_ids)
        )
    return assessment_ids


def _target_assessment_ids(
    target: Mapping[str, Any],
    vulnerability_id: str,
    previously_added: list[str],
) -> list[str]:
    target_ids = target.get("assessment_ids")
    if not isinstance(target_ids, list) or not all(
        isinstance(value, str) and value for value in target_ids
    ):
        raise TypeError(
            f"VulnScout assessment IDs for {vulnerability_id} must be non-empty strings"
        )
    unique_ids: list[str] = []
    seen = set(previously_added)
    for assessment_id in target_ids:
        if assessment_id not in seen:
            unique_ids.append(assessment_id)
            seen.add(assessment_id)
    return unique_ids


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
