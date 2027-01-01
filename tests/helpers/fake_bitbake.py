"""BitBake fake."""

from __future__ import annotations

from bb_remediate.workspace import Workspace
from tests.helpers.fake_git import FakeGit


class FakeBitbake:
    """Recording ``Bitbake`` whose image build results are configurable.

    Attributes:
        build_result: Result of every build not covered by ``build_results``.
        build_results: Results consumed one per build, before ``build_result``.
        builds: Workspace and image of every build.
        built_heads: ``HEAD`` commit of the built workspace per build.
    """

    def __init__(self, build_result: bool = True, git: FakeGit | None = None) -> None:
        """Create a fake; ``git`` enables recording the built commits."""
        self.build_result = build_result
        self.build_results: list[bool] = []
        self.git = git
        self.builds: list[tuple[Workspace, str]] = []
        self.built_heads: list[str] = []

    def build_image(self, workspace: Workspace, image_name: str) -> bool:
        """Record the build and return its configured result."""
        self.builds.append((workspace, image_name))
        if self.git is not None:
            self.built_heads.append(self.git.head_commit(workspace.root))
        return self.build_results.pop(0) if self.build_results else self.build_result

    def run_ptests(self, workspace: Workspace, image_name: str) -> bool:
        """Not expected in the integration scenarios."""
        raise AssertionError("unexpected Bitbake.run_ptests call")
