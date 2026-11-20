from bb_remediate.patching.base import PatcherBase
from bb_remediate.workspace.bitbake_devtool import BitbakeDevtool


class CodePatcher(PatcherBase):
    """Generates custom patches for vulnerabilities without upstream fixes, using an AI agent.

    Uses devtool to create patch commits and to apply them on the layer metadata.
    """

    def __init__(self, devtool: BitbakeDevtool) -> None:
        pass
