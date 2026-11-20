from bb_remediate.assessment import AssessmentAgent


class VulnScoutAgent(AssessmentAgent):
    """Processes an SBOM and product-specific context and generates remediation record proposals for unpatched vulnerabilities."""
