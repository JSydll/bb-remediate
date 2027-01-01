"""Pull-request backend fake."""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass
from pathlib import Path

from tests.helpers.fake_git import FakeGit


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
