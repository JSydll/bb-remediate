"""GitHub pull-request operations backed by the GitHub CLI."""

import json
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bb_remediate.adapters.pullrequest_backend import PullRequest
from bb_remediate.diagnostics import skip_in_dry_run, traced

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


@traced
class GitHubBackend:
    """Create and inspect pull requests using an authenticated ``gh`` CLI."""

    def __init__(
        self,
        timeout_seconds: float = 300.0,
        config: "WorkflowConfig | None" = None,
    ) -> None:
        """Initialize the backend with a bounded GitHub CLI timeout.

        Args:
            timeout_seconds: Maximum duration of a GitHub CLI invocation.
            config: Workflow settings; their ``dry_run`` flag makes pull-request
                changes log instead of execute.
        """
        if timeout_seconds <= 0:
            raise ValueError("GitHub CLI timeout must be positive")
        self.timeout_seconds = timeout_seconds
        self.config = config

    def _execute(self, workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                ["gh", *args],
                cwd=workspace,
                capture_output=True,
                text=True,
                check=False,
                timeout=self.timeout_seconds,
            )
        except FileNotFoundError as error:
            raise RuntimeError(
                "GitHub CLI 'gh' is required to use the GitHub pull-request backend"
            ) from error
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(
                f"GitHub CLI command timed out in {workspace} "
                f"after {self.timeout_seconds:g}s"
            ) from error

        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip()
            raise RuntimeError(
                f"GitHub CLI command failed in {workspace} "
                f"(gh {' '.join(args)}): {detail}"
            )
        return result

    def _execute_and_parse_json(self, workspace: Path, *args: str) -> Any:
        result = self._execute(workspace, *args)
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError(
                f"GitHub CLI returned invalid JSON in {workspace}: {error}"
            ) from error

    @skip_in_dry_run("dry-run")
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
        """Create a pull request, or return the matching existing open request.

        Args:
            workspace: Repository containing the source and target branches.
            source_branch: Branch to publish in the pull request.
            target_branch: Branch that the pull request targets.
            title: Pull-request title.
            body: Pull-request description.
            draft: Create the pull request as a draft.

        Returns:
            URL of the created or matching open pull request.

        Raises:
            RuntimeError: If the CLI fails or matching requests are unsafe.
            TypeError: If the CLI returns invalid pull-request data.
        """
        existing = self._execute_and_parse_json(
            workspace,
            "pr",
            "list",
            "--head",
            source_branch,
            "--base",
            target_branch,
            "--state",
            "open",
            "--limit",
            "1000",
            "--json",
            "url",
        )
        if not isinstance(existing, list):
            raise TypeError("GitHub CLI returned an invalid pull-request list")
        if existing:
            if len(existing) != 1:
                raise RuntimeError("Multiple matching open pull requests")
            url = existing[0].get("url") if isinstance(existing[0], dict) else None
            if not isinstance(url, str) or not url:
                raise TypeError("GitHub CLI returned an invalid pull-request URL")
            if draft and not self.get_pull_request(workspace, url).draft:
                raise RuntimeError("Existing pull request is not a draft")
            return url

        draft_option = ("--draft",) if draft else ()
        result = self._execute(
            workspace,
            "pr",
            "create",
            "--head",
            source_branch,
            "--base",
            target_branch,
            "--title",
            title,
            "--body",
            body,
            *draft_option,
        )
        pull_request = result.stdout.strip()
        if not pull_request:
            raise RuntimeError(
                "GitHub CLI created a pull request without returning its URL"
            )
        return pull_request

    def get_pull_request(self, workspace: Path, pull_request: str) -> PullRequest:
        """Read a pull request's state, branches, and revisions.

        Args:
            workspace: Repository associated with the pull request.
            pull_request: Pull-request identifier or URL accepted by GitHub CLI.

        Returns:
            Review state, branches, draft status, and revisions.

        Raises:
            RuntimeError: If the CLI fails or returns invalid JSON.
            TypeError: If the CLI returns incomplete pull-request data.
        """
        data = self._execute_and_parse_json(
            workspace,
            "pr",
            "view",
            pull_request,
            "--json",
            "state,headRefName,baseRefName,isDraft,mergeCommit,headRefOid",
        )
        if not isinstance(data, dict):
            raise TypeError("GitHub CLI returned invalid pull-request details")
        state = data.get("state")
        source = data.get("headRefName")
        target = data.get("baseRefName")
        draft = data.get("isDraft")
        merge = data.get("mergeCommit")
        source_revision = data.get("headRefOid")
        if (
            state not in {"OPEN", "CLOSED", "MERGED"}
            or not isinstance(source, str)
            or not source
            or not isinstance(target, str)
            or not target
            or not isinstance(draft, bool)
            or not isinstance(source_revision, str)
            or not source_revision
            or (merge is not None and not isinstance(merge, dict))
        ):
            raise TypeError("GitHub CLI returned incomplete pull-request details")
        revision = merge.get("oid") if merge is not None else None
        if state == "MERGED" and (not isinstance(revision, str) or not revision):
            raise TypeError("Merged pull request has no merge revision")
        if revision is not None and not isinstance(revision, str):
            raise TypeError("Invalid pull-request merge revision")
        return PullRequest(state, source, target, draft, revision, source_revision)

    @skip_in_dry_run(None)
    def mark_ready(self, workspace: Path, pull_request: str) -> None:
        """Mark a draft pull request ready for review.

        Args:
            workspace: Repository associated with the pull request.
            pull_request: Pull-request identifier or URL accepted by GitHub CLI.

        Raises:
            RuntimeError: If the CLI cannot mark the request ready.
        """
        self._execute(workspace, "pr", "ready", pull_request)

    def _list_open_pull_requests(
        self,
        workspace: Path,
        source_branch_prefix: str,
    ) -> dict[str, str]:
        pull_requests = self._execute_and_parse_json(
            workspace,
            "pr",
            "list",
            "--state",
            "open",
            "--limit",
            "1000",
            "--json",
            "headRefName,url",
        )
        if not isinstance(pull_requests, list):
            raise TypeError("GitHub CLI returned an invalid pull-request list")

        matching_pull_requests: dict[str, str] = {}
        for pull_request in pull_requests:
            if not isinstance(pull_request, dict):
                raise TypeError("GitHub CLI returned an invalid pull request")
            branch = pull_request.get("headRefName")
            url = pull_request.get("url")
            if not isinstance(branch, str) or not isinstance(url, str) or not url:
                raise TypeError("GitHub CLI returned incomplete pull-request data")
            if branch.startswith(source_branch_prefix):
                matching_pull_requests[url] = branch
        return matching_pull_requests

    def list_open(
        self,
        workspace: Path,
        source_branch_prefix: str,
    ) -> dict[str, str]:
        """Return matching open pull-request URLs mapped to source branches.

        Args:
            workspace: Repository in which to list pull requests.
            source_branch_prefix: Prefix used to select source branches.

        Returns:
            Mapping from pull-request URL to its source branch.
        """
        return self._list_open_pull_requests(workspace, source_branch_prefix)

    def list_all(
        self, workspace: Path, source_branch_prefix: str
    ) -> dict[str, tuple[str, str]]:
        """Return matching PR URLs mapped to branch names and states."""
        entries = self._execute_and_parse_json(
            workspace,
            "pr",
            "list",
            "--state",
            "all",
            "--limit",
            "1000",
            "--json",
            "headRefName,url,state,number",
        )
        if not isinstance(entries, list):
            raise TypeError("GitHub CLI returned an invalid pull-request list")
        if len(entries) >= 1000:
            raise RuntimeError(
                "Too many pull requests to safely inspect review history"
            )
        matched: list[tuple[int, str, str, str]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise TypeError("GitHub CLI returned an invalid pull request")
            branch, url, state, number = (
                entry.get("headRefName"),
                entry.get("url"),
                entry.get("state"),
                entry.get("number"),
            )
            if (
                not isinstance(branch, str)
                or not branch
                or not isinstance(url, str)
                or not url
                or not isinstance(state, str)
                or not state
                or not isinstance(number, int)
            ):
                raise TypeError("GitHub CLI returned incomplete pull-request data")
            if state not in {"OPEN", "CLOSED", "MERGED"}:
                raise ValueError(f"Unknown pull-request state: {state}")
            if branch.startswith(source_branch_prefix):
                matched.append((number, url, branch, state))
        return {
            url: (branch, state)
            for _, url, branch, state in sorted(matched, reverse=True)
        }

    def is_merged(self, workspace: Path, pull_request: str) -> bool:
        """Return whether the identified pull request has been merged.

        Args:
            workspace: Repository associated with the pull request.
            pull_request: Pull-request identifier or URL accepted by GitHub CLI.

        Returns:
            ``True`` if the pull request is merged; otherwise, ``False``.
        """
        state = self._execute_and_parse_json(
            workspace,
            "pr",
            "view",
            pull_request,
            "--json",
            "state",
        )
        if not isinstance(state, dict) or not isinstance(state.get("state"), str):
            raise TypeError("GitHub CLI returned an invalid pull-request state")
        return state["state"].upper() == "MERGED"
