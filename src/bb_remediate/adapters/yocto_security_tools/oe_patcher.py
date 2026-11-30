from bb_remediate import PackageRemediationTask
from bb_remediate.patching import UpstreamPatcher


class OpenEmbeddedPatcher(UpstreamPatcher):
    """Finds and applies upstream metadata patches to a package task.
    
    Makes use of the CveMetadataExtractor and CveAgent to discover and then apply
    suitable upstream patches.
    """

    def patch(self, task: PackageRemediationTask) -> bool:
        """Apply suitable upstream metadata patches.

        Args:
            task: Package task to patch.

        Returns:
            ``True`` on success, otherwise ``False``.
        """


class CveMetadataExtractor:
    """Adapts the cve-metadata-extractor.

    Prepares CVE fix metadata for cve-agent.

    See:
        https://github.com/Ericsson/yocto-security-tools/blob/main/docs/cve-metadata-extractor.md
    """

    def extract(self, task: PackageRemediationTask) -> bool:
        """Prepare CVE metadata for a package task.

        Args:
            task: Package task containing CVE findings.

        Returns:
            ``True`` on success, otherwise ``False``.
        """


class CveAgent:
    """Adapts the AI-assisted cve-agent backporting workflow.

    See:
        https://github.com/Ericsson/yocto-security-tools/blob/main/docs/cve-agent.md
    """

    def patch(self, task: PackageRemediationTask) -> bool:
        """Backport CVE fixes for a package task.

        Args:
            task: Package task containing CVE findings.

        Returns:
            ``True`` on success, otherwise ``False``.
        """
