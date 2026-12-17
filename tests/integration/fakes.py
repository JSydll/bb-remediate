"""In-memory fakes for the external edges of the remediation workflow.

Every fake records its interactions for later assertions. Git lives in
``fake_git``.
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass
from pathlib import Path

from fake_git import FakeGit

from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


@dataclass
class PullRequest:
    """One pull request opened through the backend.

    Attributes:
        workspace: Workspace the pull request was opened from.
        source_branch: Head branch.
        target_branch: Base branch.
        title: Pull-request title.
        body: Pull-request description.
        identifier: Identifier handed out by the backend.
        state: ``OPEN``, ``CLOSED`` or ``MERGED``.
    """

    workspace: Path
    source_branch: str
    target_branch: str
    title: str
    body: str
    identifier: str = ""
    state: str = "OPEN"


class FakePullRequestBackend:
    """Stateful ``PullRequestBackend`` simulating human review decisions.

    Attributes:
        created: Pull requests opened so far, in order.
        creation_failures: Number of upcoming ``create_pull_request`` calls
            that fail by returning an empty identifier.
    """

    def __init__(self, git: FakeGit | None = None) -> None:
        """Create a backend; ``git`` lets :meth:`merge` update ``origin``."""
        self.git = git
        self.created: list[PullRequest] = []
        self.creation_failures = 0
        self.merged_checks: list[str] = []
        self._numbers = itertools.count(1)
        self._lock = threading.Lock()

    def get(self, identifier: str) -> PullRequest:
        """Return the pull request with the given identifier."""
        return next(pr for pr in self.created if pr.identifier == identifier)

    def branches(self, state: str = "OPEN") -> list[str]:
        """Return the source branches of pull requests in ``state``."""
        return [pr.source_branch for pr in self.created if pr.state == state]

    def merge(self, identifier: str) -> None:
        """Merge a pull request, as a reviewer would, including its Git effect."""
        pull_request = self.get(identifier)
        assert pull_request.state == "OPEN", f"{identifier} is not open"
        pull_request.state = "MERGED"
        if self.git is not None:
            self.git.merge_remote(
                pull_request.source_branch, pull_request.target_branch
            )

    def close(self, identifier: str) -> None:
        """Close a pull request without merging it."""
        pull_request = self.get(identifier)
        assert pull_request.state == "OPEN", f"{identifier} is not open"
        pull_request.state = "CLOSED"

    def list_open(self, workspace: Path, source_branch_prefix: str) -> dict[str, str]:
        """Return open pull requests whose branch matches the prefix."""
        return {
            pr.identifier: pr.source_branch
            for pr in self.created
            if pr.state == "OPEN" and pr.source_branch.startswith(source_branch_prefix)
        }

    def list_all(
        self, workspace: Path, source_branch_prefix: str
    ) -> dict[str, tuple[str, str]]:
        """Return the review state of every matching pull request."""
        return {
            pr.identifier: (pr.source_branch, pr.state)
            for pr in self.created
            if pr.source_branch.startswith(source_branch_prefix)
        }

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Open a pull request unless a failure is pending."""
        with self._lock:
            if self.creation_failures:
                self.creation_failures -= 1
                return ""
            pull_request = PullRequest(
                workspace,
                source_branch,
                target_branch,
                title,
                body,
                f"PR-{next(self._numbers)}",
            )
            self.created.append(pull_request)
            return pull_request.identifier

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Return whether a pull request was merged."""
        self.merged_checks.append(pull_request)
        return self.get(pull_request).state == "MERGED"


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


class FakeAssessmentAgent:
    """Deterministic ``AssessmentAgent`` marking every finding as affected.

    Attributes:
        strategy: Default strategy proposed for every recipe.
        severity: Default severity.
        strategies: Per-recipe strategy overrides.
        severities: Per-recipe severity overrides.
        failing: Recipes whose assessment fails.
        assessed: Tasks the agent was asked to assess.
    """

    def __init__(
        self,
        strategy: PatcherStrategy = PatcherStrategy.CUSTOM_PATCH,
        severity: str = "HIGH",
    ) -> None:
        """Create an agent proposing ``strategy`` with ``severity``."""
        self.strategy = strategy
        self.severity = severity
        self.strategies: dict[str, str] = {}
        self.severities: dict[str, str] = {}
        self.failing: set[str] = set()
        self.assessed: list[PackageRemediationTask] = []

    def assess(self, task: PackageRemediationTask) -> bool:
        """Fill the task's records unless the recipe is configured to fail."""
        self.assessed.append(task)
        if task.name in self.failing:
            return False
        for record in task.records.values():
            record.assessment_status = "affected"
            record.strategy = self.strategies.get(task.name, self.strategy)
            record.severity = self.severities.get(task.name, self.severity)
            record.first_fixed_version = "9.9"
            record.recommendation_rationale = "Fake assessment"
            record.threat_model_context = "Fake context"
        return True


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


class FakeUpstreamPatcher:
    """``UpstreamPatcher`` that must not be reached."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Fail: upstream patching is out of scope for the scenarios."""
        raise AssertionError("unexpected upstream patcher call")


__all__ = [
    "FakeAssessmentAgent",
    "FakeBitbake",
    "FakeCodePatcher",
    "FakeGit",
    "FakePullRequestBackend",
    "FakeUpstreamPatcher",
    "PullRequest",
]
