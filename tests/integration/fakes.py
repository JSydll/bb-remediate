"""In-memory fakes for the external edges of the remediation workflow.

Every fake records its interactions for later assertions and fails loudly
(``AssertionError``) on operations a scenario does not expect.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


class FakeGit:
    """Stateful stand-in for ``GitClient`` that never runs Git.

    Tracks branches, current branch, dirtiness and pushed branches per
    workspace. Operations succeed only for valid transitions. Every call is
    appended to ``events`` as ``(operation, *arguments)`` without the
    workspace, so tests can assert ordering.
    """

    def __init__(self, main_branch: str = "main") -> None:
        """Create a fake whose workspaces all start clean on ``main_branch``."""
        self.main_branch = main_branch
        self.events: list[tuple[str, ...]] = []

    def mark_dirty(self, workspace: Path) -> None:
        """Flag a workspace as having uncommitted changes."""
        raise NotImplementedError

    def branches(self, workspace: Path) -> set[str]:
        """Return the local branches of a workspace."""
        raise NotImplementedError

    def pushed(self, workspace: Path) -> set[str]:
        """Return the branches pushed to the fake ``origin``."""
        raise NotImplementedError

    def current_branch(self, workspace: Path) -> str:
        """Return the checked-out branch."""
        raise NotImplementedError

    def is_clean(self, workspace: Path, *, env: object = None) -> bool:
        """Return whether the workspace has no uncommitted changes."""
        raise NotImplementedError

    def list_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List local branches starting with ``prefix``."""
        raise NotImplementedError

    def is_merged(self, workspace: Path, branch: str, base: str) -> bool:
        """Return whether ``branch`` was integrated into ``base``."""
        raise NotImplementedError

    def create_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Create ``branch`` from ``base`` and check it out."""
        raise NotImplementedError

    def checkout_branch(self, workspace: Path, branch: str) -> bool:
        """Check out an existing branch of a clean workspace."""
        raise NotImplementedError

    def synchronize_branch(self, workspace: Path, branch: str, upstream: str) -> bool:
        """Recreate ``branch`` at ``upstream`` and check it out."""
        raise NotImplementedError

    def commit_paths(self, workspace: Path, paths: list[Path], message: str) -> bool:
        """Commit existing files on the current branch."""
        raise NotImplementedError

    def commit_all(self, workspace: Path, message: str, *, env: object = None) -> bool:
        """Commit pending changes; a clean workspace is a successful no-op."""
        raise NotImplementedError

    def push_branch(self, workspace: Path, branch: str) -> bool:
        """Publish an existing local branch to the fake ``origin``."""
        raise NotImplementedError

    def cherry_pick(self, workspace: Path, commit: str) -> bool:
        """Integrate a known branch into the current branch."""
        raise NotImplementedError


@dataclass
class PullRequest:
    """Arguments of one ``create_pull_request`` call."""

    workspace: Path
    source_branch: str
    target_branch: str
    title: str
    body: str


class FakePullRequestBackend:
    """Recording ``PullRequestBackend``.

    Attributes:
        open_pull_requests: Result of ``list_open``.
        create_result: Identifier returned by ``create_pull_request``; an
            empty string simulates a failure.
        created: Pull requests opened so far.
    """

    def __init__(self) -> None:
        """Create a backend without open pull requests that accepts creation."""
        self.open_pull_requests: dict[str, str] = {}
        self.create_result = "PR-1"
        self.created: list[PullRequest] = []

    def list_open(self, workspace: Path, source_branch_prefix: str) -> dict[str, str]:
        """Return the configured open pull requests."""
        raise NotImplementedError

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Record the pull request and return ``create_result``."""
        raise NotImplementedError

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Not expected in the first scenarios."""
        raise AssertionError("unexpected PullRequestBackend.is_merged call")


class FakeBitbake:
    """Recording ``Bitbake`` whose image build result is configurable."""

    def __init__(self, build_result: bool = True) -> None:
        """Create a fake returning ``build_result`` for every image build."""
        self.build_result = build_result
        self.builds: list[tuple[Workspace, str]] = []

    def build_image(self, workspace: Workspace, image_name: str) -> bool:
        """Record the build and return ``build_result``."""
        raise NotImplementedError

    def run_ptests(self, workspace: Workspace, image_name: str) -> bool:
        """Not expected in the first scenarios."""
        raise AssertionError("unexpected Bitbake.run_ptests call")


class FakeAssessmentAgent:
    """Deterministic ``AssessmentAgent`` marking every finding as affected."""

    def __init__(self, strategy: str = "custom_patch", severity: str = "HIGH") -> None:
        """Create an agent proposing ``strategy`` with ``severity``."""
        self.strategy = strategy
        self.severity = severity
        self.assessed: list[PackageRemediationTask] = []

    def assess(self, task: PackageRemediationTask) -> bool:
        """Fill the task's records and report success."""
        raise NotImplementedError


class FakeCodePatcher:
    """Stand-in for ``CodePatcher`` that writes a marker file as its patch."""

    def __init__(self, git: FakeGit, result: bool = True) -> None:
        """Create a patcher that dirties its workspace in ``git``."""
        self.git = git
        self.result = result
        self.patched: list[tuple[PackageRemediationTask, Workspace]] = []

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Record the call, write the marker file and return ``result``."""
        raise NotImplementedError


class FakeUpstreamPatcher:
    """``UpstreamPatcher`` that must not be reached."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Fail: upstream patching is out of scope for the first scenarios."""
        raise AssertionError("unexpected upstream patcher call")
