from bb_remediate.patching import UpstreamPatcher


class OePatcher(UpstreamPatcher):
    """Finds existing patches in upstream layers or related distros and allows apply them on the local metadata using devtool."""


class CveMetadataExtractor:
    """Adapter for the cve-metadata-extractor.

    Finds fix commits for CVEs by querying multiple public sources and writes a single cve-metadata.json that the cve-agent can consume.

    See [docs](https://github.com/Ericsson/yocto-security-tools/blob/main/docs/cve-metadata-extractor.md).
    """


class CveAgent:
    """Adapter for the cve-agent.

    Orchestrates CVE backporting with AI assistance, using the cve-corrector in a subprocess.

    See [docs](https://github.com/Ericsson/yocto-security-tools/blob/main/docs/cve-agent.md).
    """
