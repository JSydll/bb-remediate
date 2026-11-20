from bb_remediate.patching import UpstreamPatcher
from bb_remediate.patching.code_patcher import CodePatcher
from bb_remediate.patching.revision_patcher import RevisionPatcher


class PatchEngine:
    """Creates patches based on project- and package-specific context, such as the concrete package version and configuration."""

    def __init__(
        self,
        revision_patcher: RevisionPatcher,
        upstream_patcher: UpstreamPatcher,
        code_patcher: CodePatcher,
    ) -> None:
        pass
