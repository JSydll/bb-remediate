"""In-memory fakes for the external edges of the remediation workflow.

Every fake records its interactions for later assertions and fails loudly
(``AssertionError``) on operations a scenario does not expect.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from bb_remediate.patching.patcher_config import PatcherStrategy
from bb_remediate.tasks import PackageRemediationTask
from bb_remediate.workspace import Workspace


@dataclass
class _Repository:
    main_branch: str
    branches: set[str] = field(default_factory=set)
    pushed: set[str] = field(default_factory=set)
    integrated: dict[str, set[str]] = field(default_factory=dict)
    dirty: bool = False
    current: str = ""

    def __post_init__(self) -> None:
        self.branches.add(self.main_branch)
        self.current = self.main_branch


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
        self._repos: dict[Path, _Repository] = {}

    def _repo(self, workspace: Path) -> _Repository:
        key = Path(workspace).resolve()
        if key not in self._repos:
            self._repos[key] = _Repository(self.main_branch)
        return self._repos[key]

    def _log(self, *event: str) -> None:
        self.events.append(event)

    def mark_dirty(self, workspace: Path) -> None:
        """Flag a workspace as having uncommitted changes."""
        self._repo(workspace).dirty = True

    def branches(self, workspace: Path) -> set[str]:
        """Return the local branches of a workspace."""
        return set(self._repo(workspace).branches)

    def pushed(self, workspace: Path) -> set[str]:
        """Return the branches pushed to the fake ``origin``."""
        return set(self._repo(workspace).pushed)

    @staticmethod
    def _require_known(repo: _Repository, *references: str) -> None:
        for reference in references:
            if reference not in repo.branches:
                raise RuntimeError(f"Git reference {reference} is unavailable")

    def current_branch(self, workspace: Path) -> str:
        """Return the checked-out branch."""
        self._log("current_branch")
        return self._repo(workspace).current

    def head_commit(self, workspace: Path, *, env: object = None) -> str:
        """Return the fake commit associated with the checked-out branch."""
        return self._repo(workspace).current

    def head_commit_at_ref(self, workspace: Path, reference: str) -> str:
        """Resolve a local or fetched branch to its fake commit."""
        repo = self._repo(workspace)
        self._require_known(repo, reference)
        return reference.removeprefix("origin/")

    def remote_branch_exists(self, workspace: Path, branch: str) -> bool:
        """Return whether the fake remote contains the branch."""
        repo = self._repo(workspace)
        return branch == self.main_branch or branch in repo.pushed

    def fetch_ref(
        self, workspace: Path, branch: str, *, update_tracking: bool = True
    ) -> bool:
        """Fetch a known fake remote branch."""
        if not update_tracking:
            raise NotImplementedError("FakeGitClient only fetches tracking branches")
        self._log("fetch_ref", branch)
        if not self.remote_branch_exists(workspace, branch):
            return False
        self._repo(workspace).branches.add(f"origin/{branch}")
        return True

    def is_clean(self, workspace: Path, *, env: object = None) -> bool:
        """Return whether the workspace has no uncommitted changes."""
        self._log("is_clean")
        return not self._repo(workspace).dirty

    def list_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List local branches starting with ``prefix``."""
        self._log("list_branches", prefix)
        return sorted(b for b in self._repo(workspace).branches if b.startswith(prefix))

    def list_remote_branches(
        self, workspace: Path, prefix: str, *, include_tags_and_oids: bool = False
    ) -> list[str]:
        """List pushed branches starting with ``prefix``."""
        if include_tags_and_oids:
            raise NotImplementedError("FakeGit only lists branch names")
        self._log("list_remote_branches", prefix)
        return sorted(b for b in self._repo(workspace).pushed if b.startswith(prefix))

    def list_files_at_ref(
        self, workspace: Path, reference: str, directory: Path
    ) -> list[Path]:
        """List the fake workspace's record files."""
        root = Path(workspace)
        record_dir = root / directory
        return sorted(p.relative_to(root) for p in record_dir.glob("*") if p.is_file())

    def read_file_at_ref(self, workspace: Path, reference: str, path: Path) -> str:
        """Read an unchanged fake record."""
        return (Path(workspace) / path).read_text(encoding="utf-8")

    def is_merged(self, workspace: Path, branch: str, base: str) -> bool:
        """Return whether ``branch`` was integrated into ``base``."""
        self._log("is_merged", branch, base)
        repo = self._repo(workspace)
        self._require_known(repo, branch, base)
        return branch == base or branch in repo.integrated.get(base, set())

    def create_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Create ``branch`` from ``base`` and check it out."""
        self._log("create_branch", branch, base)
        repo = self._repo(workspace)
        if repo.dirty or branch in repo.branches or base not in repo.branches:
            return False
        repo.branches.add(branch)
        repo.current = branch
        return True

    def checkout_branch(self, workspace: Path, branch: str) -> bool:
        """Check out an existing branch of a clean workspace."""
        self._log("checkout_branch", branch)
        repo = self._repo(workspace)
        if repo.dirty or branch not in repo.branches:
            return False
        repo.current = branch
        return True

    def synchronize_branch(self, workspace: Path, branch: str, upstream: str) -> bool:
        """Recreate ``branch`` at ``upstream`` and check it out."""
        self._log("synchronize_branch", branch, upstream)
        repo = self._repo(workspace)
        if repo.dirty or upstream not in repo.branches:
            return False
        repo.branches.add(branch)
        repo.integrated[branch] = set(repo.integrated.get(upstream, set()))
        repo.current = branch
        return True

    def commit_paths(self, workspace: Path, paths: list[Path], message: str) -> bool:
        """Commit existing files on the current branch."""
        self._log("commit_paths", message)
        root = Path(workspace).resolve()
        return bool(paths) and all((root / path).is_file() for path in paths)

    def commit_all(self, workspace: Path, message: str, *, env: object = None) -> bool:
        """Commit pending changes; a clean workspace is a successful no-op."""
        self._log("commit_all", message)
        self._repo(workspace).dirty = False
        return True

    def push_branch(
        self,
        workspace: Path,
        branch: str,
        *,
        expected_remote_head: str | None = None,
        only_if_absent: bool = False,
    ) -> bool:
        """Publish an existing local branch to the fake ``origin``."""
        self._log("push_branch", branch)
        repo = self._repo(workspace)
        if (
            branch not in repo.branches
            or repo.dirty
            or (only_if_absent and branch in repo.pushed)
        ):
            return False
        repo.pushed.add(branch)
        return True

    def merge_branch(self, workspace: Path, reference: str) -> bool:
        """Merge a known fake feature commit into the current branch."""
        self._log("merge_branch", reference)
        repo = self._repo(workspace)
        if repo.dirty or reference not in repo.branches:
            return False
        repo.integrated.setdefault(repo.current, set()).add(reference)
        return True

    def cherry_pick(self, workspace: Path, commit: str) -> bool:
        """Integrate a known branch into the current branch."""
        self._log("cherry_pick", commit)
        repo = self._repo(workspace)
        if repo.dirty or commit not in repo.branches or commit == repo.current:
            return False
        repo.integrated.setdefault(repo.current, set()).add(commit)
        return True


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
        self.list_open_calls: list[str] = []

    def list_open(self, workspace: Path, source_branch_prefix: str) -> dict[str, str]:
        """Return the configured open pull requests."""
        self.list_open_calls.append(source_branch_prefix)
        return {
            pr: branch
            for pr, branch in self.open_pull_requests.items()
            if branch.startswith(source_branch_prefix)
        }

    def list_all(
        self, workspace: Path, source_branch_prefix: str
    ) -> dict[str, tuple[str, str]]:
        """Return known matching review states."""
        return {
            pr: (branch, "OPEN")
            for pr, branch in self.open_pull_requests.items()
            if branch.startswith(source_branch_prefix)
        }

    def create_pull_request(
        self,
        workspace: Path,
        source_branch: str,
        target_branch: str,
        title: str,
        body: str,
    ) -> str:
        """Record the pull request and return ``create_result``."""
        self.created.append(
            PullRequest(workspace, source_branch, target_branch, title, body)
        )
        return self.create_result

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
        self.builds.append((workspace, image_name))
        return self.build_result

    def run_ptests(self, workspace: Workspace, image_name: str) -> bool:
        """Not expected in the first scenarios."""
        raise AssertionError("unexpected Bitbake.run_ptests call")


class FakeAssessmentAgent:
    """Deterministic ``AssessmentAgent`` marking every finding as affected."""

    def __init__(
        self,
        strategy: PatcherStrategy = PatcherStrategy.CUSTOM_PATCH,
        severity: str = "HIGH",
    ) -> None:
        """Create an agent proposing ``strategy`` with ``severity``."""
        self.strategy = strategy
        self.severity = severity
        self.assessed: list[PackageRemediationTask] = []

    def assess(self, task: PackageRemediationTask) -> bool:
        """Fill the task's records and report success."""
        self.assessed.append(task)
        for record in task.records.values():
            record.assessment_status = "affected"
            record.strategy = self.strategy
            record.severity = self.severity
            record.first_fixed_version = "9.9"
            record.recommendation_rationale = "Fake assessment"
            record.threat_model_context = "Fake context"
        return True


class FakeCodePatcher:
    """Stand-in for ``CodePatcher`` that writes a marker file as its patch."""

    def __init__(self, git: FakeGit, result: bool = True) -> None:
        """Create a patcher that dirties its workspace in ``git``."""
        self.git = git
        self.result = result
        self.patched: list[tuple[PackageRemediationTask, Workspace]] = []

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Record the call, write the marker file and return ``result``."""
        self.patched.append((task, workspace))
        marker = workspace.root / "patches" / f"{task.name}.patch"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("fake patch\n", encoding="utf-8")
        self.git.mark_dirty(workspace.root)
        return self.result


class FakeUpstreamPatcher:
    """``UpstreamPatcher`` that must not be reached."""

    def patch(self, task: PackageRemediationTask, workspace: Workspace) -> bool:
        """Fail: upstream patching is out of scope for the first scenarios."""
        raise AssertionError("unexpected upstream patcher call")
