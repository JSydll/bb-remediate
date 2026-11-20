from typing import Protocol, runtime_checkable


@runtime_checkable
class UpstreamPatcher(Protocol):
    """Interface for finding and applying existing patches from upstream sources."""
