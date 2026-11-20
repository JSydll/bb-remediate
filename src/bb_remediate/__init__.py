from dataclasses import dataclass


@dataclass
class LayerRemediationTask:
    """Represents the remediation state for vulnerabilities stemming from different packages in a single layer that could be mitigated by a layer revision upgrade."""


@dataclass
class PackageRemediationTask:
    """Represents the remediation state for all unpatched vulnerabilities of a single package."""


@dataclass
class RemediationRecord:
    """Represents the context, rationale and (proposed) remediation strategy for a single vulnerability."""


class PackageRemediationTaskFactory:
    """Processes an SBOM and creates package remediation tasks from it."""
