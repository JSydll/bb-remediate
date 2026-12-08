"""Load and normalize vulnerability findings from SPDX 3 Yocto SBOMs."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

from spdx_python_model import LoadError, load


@dataclass(frozen=True)
class SBOMFinding:
    """Finding metadata extracted from an SPDX 3 package relationship."""

    vulnerability_id: str
    recipe: str
    layer: str
    current_version: str
    summary: str
    affected_sources: list[str]


def load_sbom_findings(path: Path) -> list[SBOMFinding]:
    """Load SPDX 3 vulnerability findings associated with Yocto packages.

    Args:
        path: Path to the SPDX 3 JSON or XML SBOM file.

    Returns:
        SBOM findings sorted by layer, recipe, and vulnerability ID.

    Raises:
        ValueError: If the SBOM cannot be loaded or contains conflicting
            package versions or invalid Yocto package URLs.
    """
    try:
        _, object_set = load(path)
    except (LoadError, OSError, TypeError, ValueError) as error:
        raise ValueError(f"Unable to load SPDX 3 SBOM at {path}: {error}") from error

    objects = object_set.objects
    packages = {
        obj.get_id(): obj for obj in objects if type(obj).__name__ == "software_Package"
    }
    excluded = _vex_exclusions(objects)
    findings: dict[tuple[str, str, str], SBOMFinding] = {}

    for relationship in objects:
        if type(relationship).__name__ not in (
            "Relationship",
            "LifecycleScopedRelationship",
        ):
            continue
        if _relationship_type(relationship) != "hasAssociatedVulnerability":
            continue
        package = getattr(relationship, "from_", None)
        if package is None or package.get_id() not in packages:
            continue
        finding_metadata = _package_metadata(package)
        for vulnerability in getattr(relationship, "to", []):
            vulnerability_id = _vulnerability_id(vulnerability)
            if vulnerability_id is None:
                continue
            if (package.get_id(), vulnerability_id) in excluded:
                continue
            finding = SBOMFinding(
                vulnerability_id=vulnerability_id,
                recipe=finding_metadata[0],
                layer=finding_metadata[1],
                current_version=finding_metadata[2],
                summary=(
                    getattr(vulnerability, "summary", None)
                    or getattr(vulnerability, "description", None)
                    or ""
                ),
                affected_sources=finding_metadata[3],
            )
            key = (finding.layer, finding.recipe, finding.vulnerability_id)
            previous = findings.get(key)
            if previous is not None and (
                previous.current_version != finding.current_version
            ):
                raise ValueError(
                    "SPDX SBOM reports conflicting versions for "
                    f"{finding.layer}/{finding.recipe}/{finding.vulnerability_id}"
                )
            findings.setdefault(key, finding)

    return sorted(
        findings.values(),
        key=lambda finding: (
            finding.layer.casefold(),
            finding.recipe.casefold(),
            finding.vulnerability_id,
        ),
    )


def _package_metadata(package: object) -> tuple[str, str, str, list[str]]:
    """Extract remediation metadata from an SPDX Yocto package.

    Args:
        package: SPDX software package object.

    Returns:
        A tuple containing the recipe, layer, package version, and download
        locations for the package.

    Raises:
        ValueError: If the package does not contain a valid Yocto package URL.
    """
    package_url = getattr(package, "software_packageUrl", None)
    if not isinstance(package_url, str) or not package_url:
        for identifier in getattr(package, "externalIdentifier", []):
            if str(getattr(identifier, "externalIdentifierType", "")).lower().endswith(
                "packageurl"
            ) and isinstance(getattr(identifier, "identifier", None), str):
                package_url = identifier.identifier
                break

    recipe, layer, purl_version = _parse_yocto_package_url(package_url)
    package_version = getattr(package, "software_packageVersion", None)
    version = (
        package_version
        if isinstance(package_version, str) and package_version
        else purl_version
    )
    download_location = getattr(package, "software_downloadLocation", None)
    sources = [download_location] if isinstance(download_location, str) else []
    return recipe, layer, version, sources


def _parse_yocto_package_url(package_url: object) -> tuple[str, str, str]:
    """Parse recipe, layer, and version fields from a Yocto package URL.

    Args:
        package_url: Package URL to parse.

    Returns:
        A tuple containing the decoded recipe name, layer name, and version.

    Raises:
        ValueError: If the value is not a valid ``pkg:yocto`` package URL.
    """
    if not isinstance(package_url, str) or not package_url.startswith("pkg:yocto/"):
        raise ValueError(
            f"SPDX package must have a Yocto package URL; got {package_url!r}"
        )

    path = package_url[len("pkg:yocto/") :].split("?", 1)[0].split("#", 1)[0]
    components = path.split("/")
    if len(components) < 2:
        raise ValueError(f"Invalid Yocto package URL: {package_url!r}")

    package_name, separator, purl_version = components[-1].partition("@")
    recipe = unquote(package_name)
    layer = unquote("/".join(components[:-1]))
    if not recipe or not layer:
        raise ValueError(f"Invalid Yocto package URL: {package_url!r}")
    return recipe, layer, unquote(purl_version) if separator else ""


def _relationship_type(relationship: object) -> str:
    """Get the short relationship type name from an SPDX relationship.

    Args:
        relationship: SPDX relationship object.

    Returns:
        The relationship type's final path component, or an empty string when
        no relationship type is present.
    """
    value = getattr(relationship, "relationshipType", "")
    return str(value).rsplit("/", 1)[-1]


def _vulnerability_id(vulnerability: object) -> str | None:
    """Extract a vulnerability's CVE identifier.

    Args:
        vulnerability: SPDX vulnerability object.

    Returns:
        The CVE identifier, or ``None`` if it is not a vulnerability or no
        CVE external identifier is available.
    """
    if type(vulnerability).__name__ != "security_Vulnerability":
        return None
    for identifier in getattr(vulnerability, "externalIdentifier", []):
        identifier_type = str(getattr(identifier, "externalIdentifierType", "")).lower()
        value = getattr(identifier, "identifier", None)
        if identifier_type.endswith("cve") and isinstance(value, str) and value:
            return value
    return None


def _vex_exclusions(objects: set[object]) -> set[tuple[str, str]]:
    """Collect package and CVE pairs excluded by VEX assessments.

    Args:
        objects: SPDX objects to inspect for VEX relationships.

    Returns:
        Package-ID and CVE-ID pairs marked not affected or fixed.
    """
    excluded: set[tuple[str, str]] = set()
    for relationship in objects:
        relationship_name = type(relationship).__name__
        if relationship_name not in (
            "security_VexNotAffectedVulnAssessmentRelationship",
            "security_VexFixedVulnAssessmentRelationship",
        ):
            continue
        vulnerability_id = _vulnerability_id(getattr(relationship, "from_", None))
        if vulnerability_id is None:
            continue
        for package in getattr(relationship, "to", []):
            package_id = package.get_id()
            if package_id:
                excluded.add((package_id, vulnerability_id))
    return excluded
