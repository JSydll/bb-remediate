"""Upstream patcher fake."""

from __future__ import annotations

from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


class FakeUpstreamPatcher:
    """``UpstreamPatcher`` that must not be reached."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Fail: upstream patching is out of scope for the scenarios."""
        raise AssertionError("unexpected upstream patcher call")
