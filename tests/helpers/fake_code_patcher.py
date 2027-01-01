"""Code patcher fake."""

from __future__ import annotations

from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


class FakeCodePatcher:
    """Stand-in for ``CodePatcher`` that writes a marker file as its patch.

    Attributes:
        result: Default outcome.
        results: Per-recipe outcomes.
        patched: Task and workspace of every call.
    """

    def __init__(self, result: bool = True) -> None:
        """Create a patcher reporting ``result`` by default."""
        self.result = result
        self.results: dict[str, bool] = {}
        self.patched: list[tuple[PackageRemediationTask, Workspace]] = []

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Record the call, write the marker file and return the outcome."""
        self.patched.append((task, workspace))
        marker = workspace.root / "patches" / f"{task.name}.patch"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("fake patch\n", encoding="utf-8")
        return self.results.get(task.name, self.result)
