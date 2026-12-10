"""Define remediation records and helpers for storing and loading them.

``RemediationRecord`` represents a package vulnerability assessment, while
``LayerRemediationRecord`` represents a proposed layer revision update. The
module also provides shared persistence and deserialization helpers for both
record types.
"""

from __future__ import annotations

import logging
import stat
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from functools import cache
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any, cast

import yamale
import yaml
from yamale.schema import Schema
from yamale.yamale_error import YamaleError

from bb_remediate import SCHEMAS_PATH
from bb_remediate.workflow_config import WorkflowConfig

REMEDIATION_RECORD_SUFFIXES = frozenset({".yaml", ".yml"})
PACKAGE_RECORD_SCHEMA_PATH = SCHEMAS_PATH.joinpath(
    "remediation.package-record.yaml",
)
LAYER_RECORD_SCHEMA_PATH = SCHEMAS_PATH.joinpath(
    "remediation.layer-record.yaml",
)


@dataclass
class RemediationRecord:
    """Proposal and context for one vulnerability.

    Attributes:
        vulnerability_id: SBOM finding identifier.
        recipe: Affected BitBake recipe.
        layer: Recipe's layer.
        current_version: Current package version.
        first_fixed_version: Earliest fixed package version.
        summary: Vulnerability summary.
        affected_sources: Affected source references.
        recommendation_rationale: Reason for the proposal.
        threat_model_context: Product threat-model context.
        strategy: Proposed remediation strategy.
        severity: Assessed severity.
        assessment_status: Marker for unmerged but processed records.
        source_path: Optional record source path.

    The record captures an assessment's recommendation and the context needed
    for later human review and patch execution.
    """

    vulnerability_id: str
    recipe: str
    layer: str
    current_version: str
    first_fixed_version: str
    summary: str
    affected_sources: list[str]
    recommendation_rationale: str
    threat_model_context: str
    strategy: str
    severity: str
    source_path: Path | None = None
    assessment_status: str | None = None


@dataclass
class LayerRemediationRecord:
    """Human-review proposal for a layer revision change.

    Attributes:
        layer: Layer targeted by the proposed revision update.
        current_revision: Revision currently used by the product.
        recommended_revision: Revision proposed for the layer.
        rationale: Reason for the proposed revision.
        side_effects: Known layer-wide effects or risks.
        affected_vulnerabilities: Finding IDs the proposal is intended to address.
        source_path: Optional path where the record is stored.
    """

    layer: str
    current_revision: str
    recommended_revision: str
    rationale: str
    side_effects: str
    affected_vulnerabilities: list[str]
    source_path: Path | None = None


def records_directory(config: WorkflowConfig, workspace: Path) -> Path:
    """Resolve the configured record directory within a workspace.

    Args:
        config: Workflow configuration containing the record directory.
        workspace: Repository workspace used as the relative-path base.

    Returns:
        The record directory as a path relative to the resolved workspace root.

    Raises:
        ValueError: If the configured record directory is outside the workspace.
    """
    root = workspace.resolve()
    directory = config.remediation_records_dir
    resolved_directory = (
        directory.resolve() if directory.is_absolute() else (root / directory).resolve()
    )
    try:
        return resolved_directory.relative_to(root)
    except ValueError as error:
        raise ValueError(
            "Remediation records directory must be inside workspace "
            f"{root}: {resolved_directory}"
        ) from error


def persist_records(
    config: WorkflowConfig,
    workspace: Path,
    records: list[tuple[RemediationRecord | LayerRemediationRecord, str]],
    logger: logging.Logger,
) -> list[Path] | None:
    """Serialize and persist package or layer remediation records as YAML.

    Each record is written as YAML with its workspace-relative source path
    included in the serialized payload. The appropriate Yamale schema is
    checked before writing. Successful writes also update the in-memory
    record's ``source_path``. All destinations are checked before writing;
    conflicting or ambiguous destinations require manual resolution.

    Args:
        config: Workflow configuration containing the record directory.
        workspace: Repository workspace where the records are persisted.
        records: Records paired with their output filenames.
        logger: Logger used to report serialization and filesystem failures.

    Returns:
        Workspace-relative paths for all persisted records, or ``None`` if
        configuration, serialization, or filesystem errors prevent persistence.
        An empty list is returned when ``records`` is empty.
    """
    workspace_root = workspace.resolve()
    try:
        relative_directory = records_directory(config, workspace_root)
    except ValueError as error:
        logger.error("%s", error)
        return None

    serialized_records = []
    seen_paths: set[Path] = set()
    for record, filename in records:
        relative_path = relative_directory / filename
        if (
            Path(filename).name != filename
            or relative_path.suffix.lower() not in REMEDIATION_RECORD_SUFFIXES
        ):
            logger.error(
                "Invalid remediation record filename: %s",
                relative_path,
            )
            return None
        if relative_path in seen_paths:
            logger.error(
                "Duplicate remediation record destination %s; resolve manually",
                relative_path,
            )
            return None
        seen_paths.add(relative_path)
        payload = asdict(record)
        payload["source_path"] = relative_path.as_posix()
        try:
            schema_path = (
                LAYER_RECORD_SCHEMA_PATH
                if isinstance(record, LayerRemediationRecord)
                else PACKAGE_RECORD_SCHEMA_PATH
            )
            _validate_record_payload(payload, relative_path, schema_path)
            contents = yaml.safe_dump(payload, sort_keys=True, allow_unicode=True)
        except (TypeError, ValueError, yaml.YAMLError) as error:
            logger.error("Unable to serialize remediation record: %s", error)
            return None
        serialized_records.append((record, relative_path, contents))

    records_path = workspace_root / relative_directory
    paths = []
    try:
        for record, relative_path, _ in serialized_records:
            _validate_destination(record, workspace_root / relative_path, relative_path)
        records_path.mkdir(parents=True, exist_ok=True)
        for record, relative_path, contents in serialized_records:
            (workspace_root / relative_path).write_text(contents, encoding="utf-8")
            record.source_path = relative_path
            paths.append(relative_path)
    except (OSError, UnicodeError, ValueError) as error:
        logger.error(
            "Unable to persist remediation records; resolve manually: %s", error
        )
        return None
    return paths


def _validate_destination(
    record: RemediationRecord | LayerRemediationRecord, path: Path, relative_path: Path
) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError(f"Unsafe remediation record destination: {relative_path}")
    payload = load_record_payload(path)
    if isinstance(record, LayerRemediationRecord):
        existing = layer_record_from_payload(payload, relative_path)
        matches = existing.layer == record.layer
    else:
        existing = package_record_from_payload(payload, relative_path)
        matches = (
            existing.layer,
            existing.recipe,
            existing.vulnerability_id,
        ) == (record.layer, record.recipe, record.vulnerability_id)
    if not matches:
        raise ValueError(f"Conflicting remediation record destination: {relative_path}")


def load_record_contents(contents: str, source_path: Path) -> object:
    """Decode YAML remediation record contents.

    Args:
        contents: Text read from a remediation record file.
        source_path: Path identifying the record format and error source.

    Returns:
        The decoded record object. Its structure is validated by the
        package- or layer-specific parser.

    Raises:
        ValueError: If the extension is not ``.yaml`` or ``.yml`` or contents
            are invalid YAML.
    """
    suffix = source_path.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            return yaml.safe_load(contents)
    except yaml.YAMLError as error:
        raise ValueError(
            f"Invalid remediation record at {source_path}: {error}"
        ) from error
    raise ValueError(
        f"Unsupported remediation record extension at {source_path}; "
        "expected .yaml or .yml"
    )


def load_record_payload(path: Path) -> object:
    """Read and decode a YAML remediation record.

    Args:
        path: Path to a ``.yaml`` or ``.yml`` record.

    Returns:
        The decoded record object. Its structure is validated by the
        package- or layer-specific parser.

    Raises:
        OSError: If the file cannot be read.
        ValueError: If the extension is unsupported or the contents are
            invalid YAML.
    """
    return load_record_contents(path.read_text(encoding="utf-8"), path)


def package_record_from_payload(
    payload: object,
    source_path: Path,
) -> RemediationRecord:
    """Build a package remediation record from decoded YAML data.

    Args:
        payload: Decoded YAML value expected to contain package record fields.
        source_path: Path used in validation errors and as a fallback record
            source path when the payload omits ``source_path``.

    Returns:
        The validated package remediation record.

    Raises:
        ValueError: If the payload does not conform to the package-record
            schema.
    """
    data = _validate_record_payload(
        payload,
        source_path,
        PACKAGE_RECORD_SCHEMA_PATH,
    )
    record_values = dict(data)
    record_values["source_path"] = _source_path(data, source_path)
    return RemediationRecord(**record_values)


def layer_record_from_payload(
    payload: object,
    source_path: Path,
) -> LayerRemediationRecord:
    """Build a layer remediation record from decoded YAML data.

    Args:
        payload: Decoded YAML value expected to contain layer record fields.
        source_path: Path used in validation errors and as a fallback record
            source path when the payload omits ``source_path``.

    Returns:
        The validated layer remediation record.

    Raises:
        ValueError: If the payload does not conform to the layer-record
            schema.
    """
    data = _validate_record_payload(
        payload,
        source_path,
        LAYER_RECORD_SCHEMA_PATH,
    )
    record_values = dict(data)
    record_values["source_path"] = _source_path(data, source_path)
    return LayerRemediationRecord(**record_values)


def _validate_record_payload(
    payload: object,
    source_path: Path,
    schema_path: Traversable,
) -> Mapping[str, Any]:
    schema = _record_schema(schema_path)
    try:
        yamale.validate(schema, [(payload, str(source_path))], strict=True)
    except YamaleError as error:
        raise ValueError(
            f"Invalid remediation record at {source_path}: {error}"
        ) from error
    return cast(Mapping[str, Any], payload)


@cache
def _record_schema(schema_path: Traversable) -> Schema:
    schema_content = schema_path.read_text(encoding="utf-8")
    return yamale.make_schema(content=schema_content)


def _source_path(data: Mapping[str, Any], fallback: Path) -> Path:
    value = data.get("source_path")
    if value is None:
        return fallback
    return Path(value)
