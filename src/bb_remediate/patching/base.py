from abc import ABC


class PatcherBase(ABC):
    """Incomplete, common base implementation of a patcher operating on the local source tree.

    Sets up the (devtool) workspace and cleans up on exit."""
