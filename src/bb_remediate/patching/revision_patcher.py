from bb_remediate.patching.base import PatcherBase


class RevisionPatcher(PatcherBase):
    """Determines the least common denominator revision of an upstream layer used in the project's configuration to fix vulnerabilities in packages where backporting has already been done."""
