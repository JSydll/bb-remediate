"""Stateful in-memory stand-in for ``GitClient``.

The model keeps one shared ``origin`` and one lazily created clone per
workspace path. Commits are immutable full-tree snapshots, so refs, commit
ancestry, three-way merges and rebases behave like Git for the file contents
the workflow cares about. Working trees are real directories: every file below
a workspace root is tracked, so any written file makes the workspace dirty
until it is committed.
"""

from __future__ import annotations

import functools
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

Tree = dict[str, str]
_F = TypeVar("_F", bound=Callable[..., Any])


@dataclass(frozen=True)
class Commit:
    """Immutable commit snapshot.

    Attributes:
        identifier: Unique commit identifier.
        parents: Parent commit identifiers; two for merge commits.
        tree: Repository-relative POSIX paths mapped to file contents.
        message: Commit message.
    """

    identifier: str
    parents: tuple[str, ...]
    tree: Mapping[str, str]
    message: str


@dataclass
class _Clone:
    root: Path
    branches: dict[str, str]
    tracking: dict[str, str]
    current: str | None
    head: str


@dataclass
class _Injection:
    operation: str
    argument: str | None
    raises: bool
    remaining: int


def _locked(method: _F) -> _F:
    @functools.wraps(method)
    def wrapper(self: FakeGit, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper  # type: ignore[return-value]


class FakeGit:
    """Stateful stand-in for ``GitClient`` that never runs Git.

    Operations succeed only for valid transitions. Mutating calls are appended
    to ``events`` as ``(operation, *arguments)`` without the workspace, so tests
    can assert ordering. Failures can be injected with :meth:`fail`.
    """

    def __init__(self, main_branch: str = "main") -> None:
        """Create a remote holding an empty root commit on ``main_branch``."""
        self.main_branch = main_branch
        self.events: list[tuple[str, ...]] = []
        self.commits: dict[str, Commit] = {}
        self._lock = threading.RLock()
        self._clones: dict[Path, _Clone] = {}
        self._injections: list[_Injection] = []
        root = self._new_commit((), {}, "Initial commit")
        self._remote: dict[str, str] = {main_branch: root.identifier}

    # -- test-facing inspection and manipulation ---------------------------------

    @_locked
    def fail(
        self,
        operation: str,
        argument: str | None = None,
        *,
        raises: bool = False,
        times: int = 1,
    ) -> None:
        """Make upcoming calls of ``operation`` fail.

        Args:
            operation: Name of the ``GitClient`` method.
            argument: If set, only calls having this value among their
                non-workspace arguments fail.
            raises: Raise ``RuntimeError`` instead of returning ``False``.
            times: Number of calls to fail.
        """
        self._injections.append(_Injection(operation, argument, raises, times))

    @_locked
    def remote_head(self, branch: str) -> str | None:
        """Return the commit of a branch on ``origin`` if it exists."""
        return self._remote.get(branch)

    @_locked
    def remote_branches(self) -> set[str]:
        """Return all branches on ``origin``."""
        return set(self._remote)

    @_locked
    def tree_at(self, commit: str) -> dict[str, str]:
        """Return the file snapshot of a commit."""
        return dict(self.commits[commit].tree)

    @_locked
    def remote_tree(self, branch: str) -> dict[str, str]:
        """Return the file snapshot at the head of a remote branch."""
        return self.tree_at(self._remote[branch])

    @_locked
    def advance_remote(
        self,
        branch: str,
        files: Mapping[str, str | None],
        message: str = "Remote change",
    ) -> str:
        """Commit ``files`` onto a remote branch, as another contributor would.

        Args:
            branch: Existing remote branch.
            files: Paths mapped to new contents; ``None`` deletes a path.
            message: Commit message.

        Returns:
            The new commit identifier.
        """
        parent = self.commits[self._remote[branch]]
        tree = dict(parent.tree)
        for path, content in files.items():
            if content is None:
                tree.pop(path, None)
            else:
                tree[path] = content
        commit = self._new_commit((parent.identifier,), tree, message)
        self._remote[branch] = commit.identifier
        return commit.identifier

    @_locked
    def merge_remote(self, branch: str, into: str | None = None) -> str:
        """Merge a remote branch into another on ``origin``, as a reviewer would.

        Args:
            branch: Remote branch to merge.
            into: Target branch; defaults to the main branch.

        Returns:
            The resulting head of the target branch.

        Raises:
            AssertionError: If the merge conflicts.
        """
        target = into or self.main_branch
        head, theirs = self._remote[target], self._remote[branch]
        if theirs in self._ancestors(head):
            return head
        if head in self._ancestors(theirs):
            self._remote[target] = theirs
            return theirs
        tree = self._merge_trees(
            self.commits[self._merge_base(head, theirs)].tree,
            self.commits[head].tree,
            self.commits[theirs].tree,
        )
        assert tree is not None, f"{branch} conflicts with {target}"
        merged = self._new_commit((head, theirs), tree, f"Merge {branch}")
        self._remote[target] = merged.identifier
        return merged.identifier

    @_locked
    def branches(self, workspace: Path) -> set[str]:
        """Return the local branches of a workspace."""
        return set(self._clone(workspace).branches)

    @_locked
    def pushed(self, workspace: Path) -> set[str]:
        """Return the non-main branches on ``origin``."""
        return set(self._remote) - {self.main_branch}

    # -- plumbing -------------------------------------------------------------

    def _new_commit(
        self, parents: tuple[str, ...], tree: Mapping[str, str], message: str
    ) -> Commit:
        commit = Commit(f"c{len(self.commits) + 1}", parents, dict(tree), message)
        self.commits[commit.identifier] = commit
        return commit

    def _log(self, *event: str) -> None:
        self.events.append(event)

    def _injected(self, operation: str, *arguments: str) -> bool:
        for injection in self._injections:
            if injection.operation != operation or (
                injection.argument is not None and injection.argument not in arguments
            ):
                continue
            injection.remaining -= 1
            if injection.remaining <= 0:
                self._injections.remove(injection)
            if injection.raises:
                raise RuntimeError(f"Injected {operation} failure")
            return True
        return False

    def _clone(self, workspace: Path) -> _Clone:
        key = Path(workspace).resolve()
        if key not in self._clones:
            main = self._remote[self.main_branch]
            clone = _Clone(
                key,
                {self.main_branch: main},
                {f"origin/{self.main_branch}": main},
                self.main_branch,
                main,
            )
            self._clones[key] = clone
            self._write_tree(clone, {}, self.commits[main].tree)
        return self._clones[key]

    @staticmethod
    def _scan(root: Path) -> Tree:
        return {
            path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    @staticmethod
    def _write_tree(
        clone: _Clone, old: Mapping[str, str], new: Mapping[str, str]
    ) -> None:
        for path in set(old) - set(new):
            target = clone.root / path
            target.unlink(missing_ok=True)
            for parent in target.parents:
                if parent == clone.root or any(parent.iterdir()):
                    break
                parent.rmdir()
        for path, content in new.items():
            target = clone.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")

    def _head_tree(self, clone: _Clone) -> Mapping[str, str]:
        return self.commits[clone.head].tree

    def _dirty_paths(self, clone: _Clone) -> set[str]:
        tree, scanned = self._head_tree(clone), self._scan(clone.root)
        return {
            path
            for path in set(tree) | set(scanned)
            if tree.get(path) != scanned.get(path)
        }

    def _resolve(self, clone: _Clone, reference: str) -> str:
        for refs in (clone.branches, clone.tracking):
            if reference in refs:
                return refs[reference]
        if reference in self.commits:
            return reference
        raise RuntimeError(f"Git reference {reference} is unavailable")

    def _ancestors(self, commit: str) -> set[str]:
        seen: set[str] = set()
        pending = [commit]
        while pending:
            current = pending.pop()
            if current not in seen:
                seen.add(current)
                pending.extend(self.commits[current].parents)
        return seen

    def _merge_base(self, first: str, second: str) -> str:
        common = self._ancestors(first) & self._ancestors(second)
        best = [
            commit
            for commit in common
            if not any(
                commit != other and commit in self._ancestors(other) for other in common
            )
        ]
        if not best:
            raise RuntimeError(f"Unable to find merge base of {first} and {second}")
        return min(best)

    @staticmethod
    def _merge_trees(
        base: Mapping[str, str], ours: Mapping[str, str], theirs: Mapping[str, str]
    ) -> Tree | None:
        result: Tree = {}
        for path in set(base) | set(ours) | set(theirs):
            before, mine, other = base.get(path), ours.get(path), theirs.get(path)
            if mine == other or other == before:
                value = mine
            elif mine == before:
                value = other
            else:
                return None
            if value is not None:
                result[path] = value
        return result

    def _move_head(self, clone: _Clone, commit: str) -> None:
        old = self._head_tree(clone)
        clone.head = commit
        if clone.current is not None:
            clone.branches[clone.current] = commit
        self._write_tree(clone, old, self.commits[commit].tree)

    def _switch(self, clone: _Clone, branch: str | None, commit: str) -> None:
        old = self._head_tree(clone)
        clone.current, clone.head = branch, commit
        self._write_tree(clone, old, self.commits[commit].tree)

    @staticmethod
    def _relative(clone: _Clone, path: Path) -> str:
        path = Path(path)
        return (
            path.resolve().relative_to(clone.root) if path.is_absolute() else path
        ).as_posix()

    # -- GitClient interface -------------------------------------------------

    @_locked
    def current_branch(self, workspace: Path) -> str:
        """Return the checked-out branch; detached HEAD raises like Git."""
        self._log("current_branch")
        clone = self._clone(workspace)
        if clone.current is None:
            raise RuntimeError(f"Workspace {workspace} is in detached HEAD state")
        return clone.current

    @_locked
    def head_commit(self, workspace: Path, *, env: object = None) -> str:
        """Return the checked-out commit."""
        return self._clone(workspace).head

    @_locked
    def head_commit_at_ref(self, workspace: Path, reference: str) -> str:
        """Resolve a branch, tracking branch or commit."""
        if self._injected("head_commit_at_ref", reference):
            return ""
        return self._resolve(self._clone(workspace), reference)

    @_locked
    def remote_branch_exists(self, workspace: Path, branch: str) -> bool:
        """Return whether ``origin`` has the branch."""
        self._injected("remote_branch_exists", branch)
        return branch in self._remote

    @_locked
    def fetch_ref(
        self, workspace: Path, branch: str, *, update_tracking: bool = True
    ) -> bool:
        """Update ``origin/<branch>`` from the remote."""
        if not update_tracking:
            raise NotImplementedError("FakeGit only fetches tracking branches")
        self._log("fetch_ref", branch)
        if self._injected("fetch_ref", branch) or branch not in self._remote:
            return False
        self._clone(workspace).tracking[f"origin/{branch}"] = self._remote[branch]
        return True

    @_locked
    def is_clean(
        self,
        workspace: Path,
        *,
        env: object = None,
        allowed_paths: list[Path] | None = None,
    ) -> bool:
        """Return whether the working tree equals ``HEAD``."""
        self._log("is_clean")
        if self._injected("is_clean"):
            return False
        clone = self._clone(workspace)
        allowed = {self._relative(clone, path) for path in allowed_paths or []}
        return not self._dirty_paths(clone) - allowed

    @_locked
    def list_branches(self, workspace: Path, prefix: str) -> list[str]:
        """List local branches starting with ``prefix``."""
        self._injected("list_branches", prefix)
        return sorted(
            b for b in self._clone(workspace).branches if b.startswith(prefix)
        )

    @_locked
    def list_remote_branches(
        self, workspace: Path, prefix: str, *, include_tags_and_oids: bool = False
    ) -> list[str]:
        """List ``origin`` branches starting with ``prefix``."""
        if include_tags_and_oids:
            raise NotImplementedError("FakeGit only lists branch names")
        self._injected("list_remote_branches", prefix)
        return sorted(b for b in self._remote if b.startswith(prefix))

    @_locked
    def list_files_at_ref(
        self, workspace: Path, reference: str, directory: Path
    ) -> list[Path]:
        """List files beneath ``directory`` in a ref."""
        self._injected("list_files_at_ref", reference)
        tree = self.commits[self._resolve(self._clone(workspace), reference)].tree
        prefix = Path(directory).as_posix().rstrip("/") + "/"
        return sorted(Path(path) for path in tree if path.startswith(prefix))

    @_locked
    def read_file_at_ref(self, workspace: Path, reference: str, path: Path) -> str:
        """Read a committed file."""
        self._injected("read_file_at_ref", reference)
        tree = self.commits[self._resolve(self._clone(workspace), reference)].tree
        if Path(path).as_posix() not in tree:
            raise RuntimeError(f"Unable to read {reference}:{path}")
        return tree[Path(path).as_posix()]

    @_locked
    def is_merged(self, workspace: Path, branch: str, base: str) -> bool:
        """Return whether ``branch`` is an ancestor of ``base``."""
        self._log("is_merged", branch, base)
        clone = self._clone(workspace)
        return self._resolve(clone, branch) in self._ancestors(
            self._resolve(clone, base)
        )

    @_locked
    def get_merge_base(self, workspace: Path, first: str, second: str) -> str:
        """Return the common ancestor of two refs."""
        clone = self._clone(workspace)
        return self._merge_base(
            self._resolve(clone, first), self._resolve(clone, second)
        )

    @_locked
    def list_changed_files(
        self, workspace: Path, base: str, reference: str | None = None
    ) -> list[Path]:
        """List paths changed since the merge base, or in a single-parent commit."""
        clone = self._clone(workspace)
        head = self._resolve(clone, reference or base)
        if reference is None:
            parents = self.commits[head].parents
            if len(parents) != 1:
                raise RuntimeError("Expected an existing single-parent layer commit")
            start = parents[0]
        else:
            start = self._merge_base(self._resolve(clone, base), head)
        old, new = self.commits[start].tree, self.commits[head].tree
        return sorted(Path(p) for p in set(old) | set(new) if old.get(p) != new.get(p))

    @_locked
    def create_branch(self, workspace: Path, branch: str, base: str) -> bool:
        """Create ``branch`` from ``base`` and check it out."""
        self._log("create_branch", branch, base)
        clone = self._clone(workspace)
        if self._injected("create_branch", branch) or self._dirty_paths(clone):
            return False
        if branch in clone.branches:
            return False
        commit = self._resolve(clone, base)
        clone.branches[branch] = commit
        self._switch(clone, branch, commit)
        return True

    @_locked
    def checkout_branch(self, workspace: Path, branch: str) -> bool:
        """Check out an existing local branch of a clean workspace."""
        self._log("checkout_branch", branch)
        clone = self._clone(workspace)
        if self._dirty_paths(clone) or branch not in clone.branches:
            return False
        self._switch(clone, branch, clone.branches[branch])
        return True

    @_locked
    def checkout_remote_branch(self, workspace: Path, branch: str) -> bool:
        """Create a local branch from a fetched ``origin`` branch and check it out."""
        self._log("checkout_remote_branch", branch)
        clone = self._clone(workspace)
        tracked = clone.tracking.get(f"origin/{branch}")
        if self._dirty_paths(clone) or tracked is None or branch in clone.branches:
            return False
        clone.branches[branch] = tracked
        self._switch(clone, branch, tracked)
        return True

    @_locked
    def checkout_detached(self, workspace: Path, reference: str) -> bool:
        """Detach ``HEAD`` at a ref of a clean workspace."""
        self._log("checkout_detached", reference)
        clone = self._clone(workspace)
        if self._dirty_paths(clone):
            return False
        self._switch(clone, None, self._resolve(clone, reference))
        return True

    @_locked
    def synchronize_branch(self, workspace: Path, branch: str, upstream: str) -> bool:
        """Recreate ``branch`` at ``upstream`` and check it out."""
        self._log("synchronize_branch", branch, upstream)
        clone = self._clone(workspace)
        if self._injected("synchronize_branch", branch) or self._dirty_paths(clone):
            return False
        commit = self._resolve(clone, upstream)
        clone.branches[branch] = commit
        self._switch(clone, branch, commit)
        return True

    @_locked
    def discard_changes(self, workspace: Path) -> bool:
        """Reset the working tree to ``HEAD`` and remove untracked files."""
        self._log("discard_changes")
        clone = self._clone(workspace)
        scanned = self._scan(clone.root)
        self._write_tree(clone, scanned, self._head_tree(clone))
        return True

    @_locked
    def delete_abandoned_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a local branch regardless of its merge state."""
        self._log("delete_abandoned_branch", branch)
        clone = self._clone(workspace)
        if clone.current == branch or branch not in clone.branches:
            return False
        del clone.branches[branch]
        return True

    @_locked
    def delete_branch(self, workspace: Path, branch: str) -> bool:
        """Delete a local branch that is merged into ``HEAD``."""
        self._log("delete_branch", branch)
        clone = self._clone(workspace)
        if (
            clone.current == branch
            or branch not in clone.branches
            or clone.branches[branch] not in self._ancestors(clone.head)
        ):
            return False
        del clone.branches[branch]
        return True

    @_locked
    def commit(
        self,
        workspace: Path,
        message: str | None,
        *,
        paths: list[Path] | None = None,
        all_changes: bool = False,
        amend: bool = False,
        env: object = None,
    ) -> bool:
        """Commit selected, all, or already-staged fake changes."""
        del env
        self._log("commit", message or "")
        clone = self._clone(workspace)
        if paths is not None and all_changes:
            raise ValueError("Cannot commit selected paths and all changes together")
        if not amend and message is None:
            raise ValueError("A commit message is required")
        if self._injected("commit"):
            return False
        if paths is not None:
            selected = {self._relative(clone, path) for path in paths}
            if not selected or self._dirty_paths(clone) - selected:
                return False
            scanned = self._scan(clone.root)
            tree = {
                path: contents
                for path, contents in self._head_tree(clone).items()
                if path not in selected
            }
            tree.update({path: scanned[path] for path in selected if path in scanned})
        else:
            tree = self._scan(clone.root)
        effective_message = message or self.commits[clone.head].message
        return self._commit(clone, tree, effective_message)

    def _commit(self, clone: _Clone, tree: Mapping[str, str], message: str) -> bool:
        if dict(tree) == dict(self._head_tree(clone)):
            return True
        commit = self._new_commit((clone.head,), tree, message)
        clone.head = commit.identifier
        if clone.current is not None:
            clone.branches[clone.current] = commit.identifier
        return True

    @_locked
    def push_branch(
        self,
        workspace: Path,
        branch: str,
        *,
        expected_remote_head: str | None = None,
        only_if_absent: bool = False,
        no_follow_tags: bool = False,
    ) -> bool:
        """Publish a local branch honoring lease and fast-forward rules."""
        self._log("push_branch", branch)
        clone = self._clone(workspace)
        if self._injected("push_branch", branch) or branch not in clone.branches:
            return False
        remote = self._remote.get(branch)
        local = clone.branches[branch]
        if only_if_absent and remote is not None:
            return False
        if expected_remote_head is not None:
            if remote != expected_remote_head:
                return False
        elif remote is not None and remote not in self._ancestors(local):
            return False
        self._remote[branch] = local
        clone.tracking[f"origin/{branch}"] = local
        return True

    @_locked
    def merge_branch(self, workspace: Path, reference: str) -> bool:
        """Merge a ref into the current branch with a merge commit."""
        self._log("merge_branch", reference)
        clone = self._clone(workspace)
        if self._injected("merge_branch", reference) or self._dirty_paths(clone):
            return False
        theirs = self._resolve(clone, reference)
        if theirs in self._ancestors(clone.head):
            return True
        tree = self._merge_trees(
            self.commits[self._merge_base(clone.head, theirs)].tree,
            self._head_tree(clone),
            self.commits[theirs].tree,
        )
        if tree is None:
            return False
        merged = self._new_commit((clone.head, theirs), tree, f"Merge {reference}")
        self._move_head(clone, merged.identifier)
        return True

    @_locked
    def rebase_branch(self, workspace: Path, upstream: str) -> bool:
        """Replay the current branch's commits onto ``upstream``.

        A conflicting replay leaves the branch untouched, like an aborted rebase.
        """
        self._log("rebase_branch", upstream)
        clone = self._clone(workspace)
        if self._injected("rebase_branch", upstream) or self._dirty_paths(clone):
            return False
        target = self._resolve(clone, upstream)
        if target in self._ancestors(clone.head):
            return True
        chain = []
        cursor = clone.head
        while cursor not in self._ancestors(target):
            commit = self.commits[cursor]
            if len(commit.parents) != 1:
                raise NotImplementedError("FakeGit cannot rebase merge commits")
            chain.append(commit)
            cursor = commit.parents[0]
        new_head = target
        for commit in reversed(chain):
            tree = self._merge_trees(
                self.commits[commit.parents[0]].tree,
                self.commits[new_head].tree,
                commit.tree,
            )
            if tree is None:
                return False
            new_head = self._new_commit((new_head,), tree, commit.message).identifier
        self._move_head(clone, new_head)
        return True
