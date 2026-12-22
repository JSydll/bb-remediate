"""In-memory review state backed by isolated local Git repositories."""

import subprocess
from dataclasses import dataclass, replace
from pathlib import Path

from bb_remediate.adapters.pullrequest_backend import PullRequest


def _git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@dataclass
class LocalReview:
    """A pull request and the origin repository that owns it."""

    repository: str
    review: PullRequest
    title: str
    body: str


class LocalPullRequests:
    """Track PR state by origin while reading actual remote branch heads."""

    def __init__(self) -> None:
        self.reviews: dict[str, LocalReview] = {}
        self.creation_failures = 0

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
        *,
        draft: bool = False,
    ) -> str:
        """Create a review for an already-pushed branch."""
        if self.creation_failures:
            self.creation_failures -= 1
            return ""
        identifier = f"PR-{len(self.reviews) + 1}"
        line = _git(workspace, "ls-remote", "--heads", "origin", source_branch)
        assert line, f"Source branch {source_branch} was not published"
        self.reviews[identifier] = LocalReview(
            _git(workspace, "remote", "get-url", "origin"),
            PullRequest(
                "OPEN",
                source_branch,
                target_branch,
                draft,
                source_revision=line.split()[0],
            ),
            title,
            body,
        )
        return identifier

    def get_pull_request(self, workspace: Path, pull_request: str) -> PullRequest:
        """Return review state and the current source branch head."""
        entry = self.reviews[pull_request]
        assert entry.repository == _git(workspace, "remote", "get-url", "origin")
        branch = entry.review.source_branch
        line = _git(workspace, "ls-remote", "--heads", "origin", branch)
        if line:
            entry.review = replace(entry.review, source_revision=line.split()[0])
        return entry.review

    def mark_ready(self, workspace: Path, pull_request: str) -> None:
        """Mark a draft ready after checking its repository."""
        entry = self.reviews[pull_request]
        self.get_pull_request(workspace, pull_request)
        entry.review = replace(entry.review, draft=False)

    def list_open(self, workspace: Path, source_branch_prefix: str) -> dict[str, str]:
        """Return matching open PRs belonging to the workspace origin."""
        return {
            identifier: branch
            for identifier, (branch, state) in self.list_all(
                workspace, source_branch_prefix
            ).items()
            if state == "OPEN"
        }

    def list_all(
        self, workspace: Path, source_branch_prefix: str
    ) -> dict[str, tuple[str, str]]:
        """Return matching review history for the workspace origin."""
        repository = _git(workspace, "remote", "get-url", "origin")
        return {
            identifier: (entry.review.source_branch, entry.review.state)
            for identifier, entry in reversed(list(self.reviews.items()))
            if entry.repository == repository
            and entry.review.source_branch.startswith(source_branch_prefix)
        }

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Return whether a review is merged."""
        return self.get_pull_request(workspace, pull_request).state == "MERGED"
