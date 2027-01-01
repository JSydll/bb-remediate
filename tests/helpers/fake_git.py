"""In-process fake Git helper shared by unit and integration tests."""

from __future__ import annotations

import fnmatch
import functools
import hashlib
import re
import subprocess
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from bb_remediate.adapters.git_client import GitClient

_COMMAND_ERRORS = (
    FileNotFoundError,
    IndexError,
    KeyError,
    OSError,
    StopIteration,
    ValueError,
)
Tree = dict[str, str]
_F = TypeVar("_F", bound=Callable[..., Any])


@dataclass
class _Commit:
    oid: str
    parents: tuple[str, ...]
    tree: dict[str, str]
    message: str


@dataclass
class _Remote:
    path: Path
    branches: dict[str, str] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    annotated_tags: set[str] = field(default_factory=set)


@dataclass
class _Repository:
    root: Path
    branch: str | None = None
    head: str = ""
    branches: dict[str, str] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    annotated_tags: set[str] = field(default_factory=set)
    tracking: dict[str, str] = field(default_factory=dict)
    remotes: dict[str, list[str]] = field(default_factory=dict)
    push_remotes: dict[str, list[str]] = field(default_factory=dict)
    index: dict[str, str] = field(default_factory=dict)
    config: dict[str, list[str]] = field(default_factory=dict)
    bare: bool = False
    submodules: dict[str, Path] = field(default_factory=dict)
    objects: set[str] = field(default_factory=set)


class CommandFakeGit:
    """Simulate the Git command surface used by the test suite."""

    def __init__(self) -> None:
        """Create an empty fake Git environment."""
        self.repositories: dict[Path, _Repository] = {}
        self.remotes: dict[str, _Remote] = {}
        self.commits: dict[str, _Commit] = {}
        self._counter = 0

    def reset(self) -> None:
        """Discard all repository state between tests."""
        self.repositories.clear()
        self.remotes.clear()
        self.commits.clear()
        self._counter = 0

    def run(
        self,
        command: list[str] | tuple[str, ...],
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[Any]:
        """Execute a Git command in memory.

        Args:
            command: Command and arguments.
            **kwargs: ``subprocess.run``-compatible options.

        Returns:
            A completed-process result.

        Raises:
            AssertionError: If the command is not Git.
        """
        args = list(command)
        if not args or args[0] != "git":
            raise AssertionError(
                f"External command execution is forbidden in tests: {args}"
            )
        cwd = Path(kwargs.get("cwd") or Path.cwd()).resolve()
        if "--git-dir=" in " ".join(args):
            for argument in list(args):
                if argument.startswith("--git-dir="):
                    cwd = Path(argument.removeprefix("--git-dir=")).resolve()
                    args.remove(argument)
                    break
        git_args = args[1:]
        while git_args[:1] == ["-c"]:
            git_args = git_args[2:]
        if git_args[:1] == ["--literal-pathspecs"]:
            git_args = git_args[1:]
        working_directory = (
            git_args[1] if git_args[:1] == ["-C"] and len(git_args) > 1 else None
        )
        if working_directory is not None:
            git_args = git_args[2:]
            cwd = Path(working_directory).resolve()
        try:
            stdout, stderr, code = self._dispatch(cwd, git_args, kwargs)
        except _COMMAND_ERRORS as error:
            stdout, stderr, code = "", f"{type(error).__name__}: {error}", 128
        if kwargs.get("check") and code:
            raise subprocess.CalledProcessError(code, args, stdout, stderr)
        if not kwargs.get("text", True):
            stdout = stdout.encode()
            stderr = stderr.encode()
        return subprocess.CompletedProcess(args, code, stdout, stderr)

    def _result(
        self, stdout: str = "", stderr: str = "", code: int = 0
    ) -> tuple[str, str, int]:
        return stdout, stderr, code

    def _dispatch(
        self, cwd: Path, args: list[str], kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if not args:
            return self._result(code=128, stderr="missing command")
        command, rest = args[0], args[1:]
        if command == "init":
            return self._init(cwd, rest)
        repository = self._repository_for(cwd)
        if command in {"clone"}:
            return self._clone(cwd, rest)
        if repository is None:
            return self._result(code=128, stderr=f"not a git repository: {cwd}")
        handlers = {
            "config": self._config,
            "add": self._add,
            "commit": self._commit,
            "rev-parse": self._rev_parse,
            "rev-list": self._rev_list,
            "status": self._status,
            "diff": self._diff,
            "diff-tree": self._diff_tree,
            "branch": self._branch,
            "checkout": self._checkout,
            "switch": self._switch,
            "remote": self._remote,
            "push": self._push,
            "fetch": self._fetch,
            "clone": self._clone,
            "merge": self._merge,
            "rebase": self._rebase,
            "cherry-pick": self._cherry_pick,
            "merge-base": self._merge_base,
            "ls-remote": self._ls_remote,
            "ls-files": self._ls_files,
            "ls-tree": self._ls_tree,
            "show": self._show,
            "log": self._log,
            "tag": self._tag,
            "show-ref": self._show_ref,
            "for-each-ref": self._for_each_ref,
            "restore": self._restore,
            "clean": self._clean,
            "rm": self._remove,
            "update-index": self._update_index,
            "check-ignore": self._check_ignore,
            "check-ref-format": self._check_ref_format,
            "patch-id": self._patch_id,
            "submodule": self._submodule,
            "cat-file": self._cat_file,
        }
        handler = handlers.get(command)
        if handler is None:
            return self._result(
                code=2, stderr=f"unsupported fake Git command: {command}"
            )
        if handler in {self._clone}:
            return handler(cwd, rest)
        return handler(repository, rest, kwargs)

    def _repository_for(self, path: Path) -> _Repository | None:
        path = path.resolve()
        candidates = [
            repo
            for root, repo in self.repositories.items()
            if path == root or root in path.parents
        ]
        return max(candidates, key=lambda repo: len(repo.root.parts), default=None)

    def _init(self, cwd: Path, args: list[str]) -> tuple[str, str, int]:
        bare = "--bare" in args
        branch = "master"
        for argument in args:
            if argument.startswith("--initial-branch="):
                branch = argument.split("=", 1)[1]
        positional = [argument for argument in args if not argument.startswith("-")]
        root = Path(positional[-1]).resolve() if positional else cwd
        if not root.is_absolute():
            root = cwd / root
        root.mkdir(parents=True, exist_ok=True)
        repository = _Repository(
            root=root, branch=branch if not bare else None, bare=bare
        )
        if bare:
            self.remotes[str(root)] = _Remote(root)
        else:
            repository.index = {}
        self.repositories[root.resolve()] = repository
        return self._result()

    def _new_commit(
        self,
        parents: tuple[str, ...],
        tree: dict[str, str],
        message: str,
    ) -> str:
        self._counter += 1
        payload = f"{self._counter}\0{message}\0{sorted(tree.items())}\0{parents}"
        oid = hashlib.sha1(payload.encode()).hexdigest()
        self.commits[oid] = _Commit(oid, parents, dict(tree), message)
        return oid

    def _tree(self, repository: _Repository) -> dict[str, str]:
        return dict(self.commits[repository.head].tree) if repository.head else {}

    def _scan(self, repository: _Repository) -> dict[str, str]:
        files: dict[str, str] = {}
        ignore_file = repository.root / ".gitignore"
        ignored_patterns = (
            ignore_file.read_text(encoding="utf-8").splitlines()
            if ignore_file.exists()
            else []
        )
        for path in repository.root.rglob("*"):
            relative = path.relative_to(repository.root)
            if any(
                relative == Path(prefix) or Path(prefix) in relative.parents
                for prefix in repository.submodules
            ):
                continue
            if path.is_file():
                if any(
                    self._matches_ignore(relative.as_posix(), pattern)
                    for pattern in ignored_patterns
                ):
                    continue
                files[relative.as_posix()] = path.read_text(encoding="utf-8")
        return files

    @staticmethod
    def _matches_ignore(path: str, pattern: str) -> bool:
        pattern = pattern.rstrip()
        if not pattern or pattern.startswith("#"):
            return False
        if pattern.endswith("/"):
            return path.startswith(pattern)
        return fnmatch.fnmatch(path, pattern)

    def _write_tree(self, repository: _Repository, tree: dict[str, str]) -> None:
        old = self._scan(repository)
        for path in set(old) - set(tree):
            (repository.root / path).unlink(missing_ok=True)
        for path, contents in tree.items():
            if path in repository.submodules:
                continue
            target = repository.root / path
            if contents.startswith("gitlink:"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(contents, encoding="utf-8")
        self._remove_empty_directories(repository.root)
        repository.index = dict(tree)

    @staticmethod
    def _remove_empty_directories(root: Path) -> None:
        for path in sorted(
            root.rglob("*"), key=lambda item: len(item.parts), reverse=True
        ):
            if path.is_dir() and path != root and not any(path.iterdir()):
                path.rmdir()

    def _resolve(
        self, repository: _Repository, reference: str, *, peel: bool = True
    ) -> str:
        reference = reference.removesuffix("^{commit}").removesuffix("^{}")
        if reference == "HEAD":
            return repository.head
        if reference.startswith("origin/"):
            return repository.tracking[reference]
        if reference.startswith("refs/heads/"):
            return repository.branches[reference.removeprefix("refs/heads/")]
        if reference.startswith("refs/tags/"):
            return repository.tags[reference.removeprefix("refs/tags/")]
        if reference in repository.branches:
            return repository.branches[reference]
        if reference in repository.tags:
            return repository.tags[reference]
        if repository.bare:
            remote = self.remotes.get(str(repository.root.resolve()))
            if remote:
                if reference in remote.branches:
                    return remote.branches[reference]
                if reference in remote.tags:
                    return remote.tags[reference]
        match = re.fullmatch(r"(.+)\^(\d*)", reference)
        if match:
            current = self._resolve(repository, match.group(1))
            count = int(match.group(2) or "1")
            for _ in range(count):
                parents = self.commits[current].parents
                if not parents:
                    raise KeyError(reference)
                current = parents[0]
            return current
        if reference in repository.objects:
            return reference
        if peel and len(reference) >= 7:
            matches = [oid for oid in repository.objects if oid.startswith(reference)]
            if len(matches) == 1:
                return matches[0]
        raise KeyError(reference)

    def _config(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        file_path = repository.root / ".gitmodules" if "--file" in args else None
        if "--file" in args:
            file_path = repository.root / args[args.index("--file") + 1]
        get_all = "--get-all" in args
        get_regexp = "--get-regexp" in args
        if get_all or get_regexp or "--get" in args:
            values = self._config_values(file_path, args)
            if get_regexp:
                pattern = args[-1]
                return self._result(
                    "".join(
                        f"{key}\n{value}\0" if "--null" in args else f"{key} {value}\n"
                        for key, value in values
                        if re.match(pattern, key)
                    )
                )
            if not values:
                return self._result(code=1)
            return self._result(
                "\0".join(value for _, value in values)
                + ("\0" if "--null" in args else "\n")
            )
        if "--add" in args:
            start = args.index("--add") + 1
            repository.config.setdefault(args[start], []).append(args[start + 1])
            if args[start] == "remote.origin.url":
                repository.remotes.setdefault("origin", []).append(args[start + 1])
        elif len(args) >= 2 and not args[0].startswith("-"):
            repository.config[args[0]] = [args[1]]
        return self._result()

    def _config_values(
        self, path: Path | None, args: list[str]
    ) -> list[tuple[str, str]]:
        if path is not None and path.exists():
            values: list[tuple[str, str]] = []
            section = ""
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                match = re.match(r'\[submodule "(.+)"\]', stripped)
                if match:
                    section = f"submodule.{match.group(1)}."
                elif section and "=" in stripped:
                    key, value = stripped.split("=", 1)
                    values.append((section + key.strip(), value.strip()))
            wanted = args[-1] if args[-1] != "^submodule\\..*\\.path$" else ""
            if wanted:
                if wanted == ".*":
                    return values
                return [(key, value) for key, value in values if key == wanted]
            return values
        key = args[-1]
        repository = self._repository_for(path.parent if path else Path.cwd())
        return (
            [(key, value) for value in repository.config.get(key, [])]
            if repository
            else []
        )

    def _add(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        selected = [Path(arg) for arg in args if not arg.startswith("-")]
        if "--all" in args or "." in selected:
            selected_paths = self._scan(repository)
        else:
            selected_paths = {}
            for selected_path in selected:
                absolute = repository.root / selected_path
                if selected_path.as_posix() in repository.submodules:
                    child = self._repository_for(
                        repository.submodules[selected_path.as_posix()]
                    )
                    if child:
                        selected_paths[selected_path.as_posix()] = (
                            f"gitlink:{child.head}"
                        )
                elif absolute.is_dir():
                    for child in absolute.rglob("*"):
                        if child.is_file():
                            selected_paths[
                                child.relative_to(repository.root).as_posix()
                            ] = child.read_text(encoding="utf-8")
                elif absolute.exists():
                    selected_paths[selected_path.as_posix()] = absolute.read_text(
                        encoding="utf-8"
                    )
        for path, value in selected_paths.items():
            repository.index[path] = value
        return self._result()

    def _commit(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "-a" in args or "-am" in args or "-qam" in args:
            repository.index = self._scan(repository) | {
                path: f"gitlink:{self._repository_for(child).head}"
                for path, child in repository.submodules.items()
                if self._repository_for(child)
            }
        message = self._option_value(args, "-m") or ""
        if not message:
            for argument in args:
                if re.fullmatch(r"-[a-z]*m", argument):
                    message = args[args.index(argument) + 1]
        amend = "--amend" in args
        parents = () if not repository.head else (repository.head,)
        if amend and parents:
            parents = self.commits[parents[0]].parents
        tree = dict(repository.index)
        if not tree and repository.head and not amend:
            return self._result("nothing to commit\n", code=1)
        if (
            repository.head
            and tree == self._tree(repository)
            and "--allow-empty" not in args
        ):
            return self._result("nothing to commit\n", code=1)
        oid = self._new_commit(parents, tree, message)
        repository.objects.add(oid)
        repository.head = oid
        if repository.branch:
            repository.branches[repository.branch] = oid
        self._write_tree(repository, tree)
        return self._result(
            f"[{repository.branch or 'detached'} {oid[:7]}] {message}\n"
        )

    @staticmethod
    def _option_value(args: list[str], option: str) -> str | None:
        if option not in args:
            return None
        index = args.index(option)
        return args[index + 1] if index + 1 < len(args) else None

    def _rev_parse(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--show-toplevel" in args:
            return self._result(f"{repository.root}\n")
        if "--git-path" in args:
            name = args[args.index("--git-path") + 1]
            path = repository.root / ".git" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            return self._result(f"{path}\n")
        if "--end-of-options" in args:
            reference = args[args.index("--end-of-options") + 1]
        else:
            reference = next(
                (arg for arg in reversed(args) if not arg.startswith("-")),
                "HEAD",
            )
        if ":" in reference:
            ref, path = reference.split(":", 1)
            try:
                value = self.commits[self._resolve(repository, ref)].tree[path]
            except KeyError:
                return self._result(code=1)
            return self._result(f"{value.removeprefix('gitlink:')}\n")
        try:
            return self._result(f"{self._resolve(repository, reference)}\n")
        except KeyError:
            return self._result(code=1, stderr=f"unknown revision {reference}")

    def _rev_list(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        reference = args[-1]
        try:
            oid = self._resolve(repository, reference)
        except KeyError:
            return self._result(code=1)
        return self._result(" ".join((oid, *self.commits[oid].parents)) + "\n")

    def _status(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        head = self._tree(repository)
        worktree = self._scan(repository)
        for path, child in repository.submodules.items():
            subrepo = self._repository_for(child)
            worktree[path] = f"gitlink:{subrepo.head}" if subrepo else ""
        staged_changes = {
            path
            for path in set(head) | set(repository.index)
            if head.get(path) != repository.index.get(path)
        }
        worktree_changes = {
            path
            for path in set(repository.index) | set(worktree)
            if repository.index.get(path) != worktree.get(path)
        }
        untracked = set(worktree) - set(repository.index)
        records: list[str] = []
        all_paths = sorted(staged_changes | worktree_changes | untracked)
        for path in all_paths:
            first = (
                "A"
                if path not in head and path in repository.index
                else ("M" if path in staged_changes else " ")
            )
            if path in untracked:
                first, second = "?", "?"
            else:
                second = "M" if path in worktree_changes else " "
            records.append(f"{first}{second} {path}")
        if "-z" in args:
            return self._result("\0".join(records) + ("\0" if records else ""))
        return self._result("\n".join(records) + ("\n" if records else ""))

    def _changed_paths(
        self, first: dict[str, str], second: dict[str, str]
    ) -> list[str]:
        return sorted(
            path
            for path in set(first) | set(second)
            if first.get(path) != second.get(path)
        )

    def _diff(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        cached = "--cached" in args
        quiet = "--quiet" in args
        refs = [
            argument
            for argument in args
            if not argument.startswith("-") and argument != "--"
        ]
        if (
            cached
            or len(refs) >= 2
            and any(separator in refs[-1] for separator in ("..", "^"))
        ):
            old, new = self._tree(repository), repository.index
        elif refs:
            try:
                comparison = refs[0]
                if "..." in comparison:
                    first, last = comparison.split("...", 1)
                    refs = [first, last]
                oid = self._resolve(repository, refs[0])
                old = self.commits[oid].tree
                oid2 = (
                    self._resolve(repository, refs[-1].split("...")[-1])
                    if len(refs) > 1
                    else repository.head
                )
                new = self.commits[oid2].tree
            except KeyError:
                old, new = self._tree(repository), repository.index
        else:
            old, new = repository.index, self._scan(repository)
        changed = self._changed_paths(old, new)
        if quiet:
            return self._result(code=1 if changed else 0)
        if "--name-only" in args or "--name-status" in args:
            separator = "\0" if "-z" in args else "\n"
            return self._result(
                separator.join(changed) + (separator if changed else "")
            )
        patches = []
        for path in changed:
            patches.append(f"diff --git a/{path} b/{path}\n")
            patches.append(f"--- a/{path}\n+++ b/{path}\n")
            patches.append(f"-{old.get(path, '')}+{new.get(path, '')}\n")
        return self._result("".join(patches))

    def _diff_tree(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        refs = [arg for arg in args if not arg.startswith("-") and arg != "--"]
        if len(refs) >= 2:
            old = self.commits[self._resolve(repository, refs[-2])].tree
            new = self.commits[self._resolve(repository, refs[-1])].tree
        else:
            oid = self._resolve(repository, refs[-1])
            commit = self.commits[oid]
            old = self.commits[commit.parents[0]].tree if commit.parents else {}
            new = commit.tree
        paths = self._changed_paths(old, new)
        separator = "\0" if "-z" in args else "\n"
        return self._result(separator.join(paths) + (separator if paths else ""))

    def _branch(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--show-current" in args:
            return self._result((repository.branch or "") + "\n")
        if "--list" in args:
            patterns = [arg for arg in args if not arg.startswith("-")]
            refs = repository.branches
            if repository.bare:
                remote = self.remotes[str(repository.root.resolve())]
                refs = remote.branches
            matches = sorted(
                name
                for name in refs
                if not patterns
                or any(fnmatch.fnmatch(name, pattern) for pattern in patterns)
            )
            return self._result("\n".join(matches) + ("\n" if matches else ""))
        if "-d" in args or "-D" in args or "--delete" in args:
            branch = args[-1]
            if branch == repository.branch:
                return self._result(code=1)
            repository.branches.pop(branch, None)
            return self._result()
        if "-f" in args:
            branch, target = args[args.index("-f") + 1 :]
            repository.branches[branch] = self._resolve(repository, target)
            return self._result()
        positional = [arg for arg in args if not arg.startswith("-")]
        if positional:
            branch = positional[0]
            target = positional[1] if len(positional) > 1 else "HEAD"
            repository.branches[branch] = self._resolve(repository, target)
            return self._result()
        return self._result(
            "\n".join(repository.branches) + ("\n" if repository.branches else "")
        )

    def _checkout(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--ours" in args or "--theirs" in args:
            return self._result()
        if "--detach" in args or "--quiet" in args and len(args) > 1:
            reference = args[-1]
            try:
                repository.head = self._resolve(repository, reference)
                repository.branch = None
                for path, contents in self._tree(repository).items():
                    target = repository.root / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(contents, encoding="utf-8")
                repository.index = self._tree(repository)
                return self._result()
            except KeyError:
                return self._result(code=1)
        create = any(option in args for option in ("-b", "-B", "-qb"))
        if create:
            branch = args[-1]
            if branch in repository.branches and "-B" not in args:
                return self._result(code=1)
            repository.branches[branch] = repository.head
            repository.branch = branch
            return self._result()
        target = args[-1]
        if target not in repository.branches:
            return self._result(code=1)
        repository.branch, repository.head = target, repository.branches[target]
        self._write_tree(repository, self._tree(repository))
        return self._result()

    def _switch(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--detach" in args:
            oid = self._resolve(repository, args[-1])
            if self._dirty(repository):
                return self._result(code=1)
            repository.branch = None
            repository.head = oid
            self._write_tree(repository, self._tree(repository))
            return self._result()
        force = "--force-create" in args
        create = any(
            option in args
            for option in ("--create", "-c", "-qc", "--force-create", "--track")
        )
        if create:
            branch_option = next(
                (
                    option
                    for option in ("--create", "-c", "-qc", "--force-create")
                    if option in args
                ),
                None,
            )
            if branch_option:
                branch = args[args.index(branch_option) + 1]
            else:
                branch = args[-2]
            base = args[-1] if args[-1] != branch else "HEAD"
            if "--track" in args:
                branch = args[-2]
            if branch in repository.branches and not force:
                return self._result(code=1)
            repository.branches[branch] = self._resolve(repository, base)
            repository.branch, repository.head = branch, repository.branches[branch]
            self._write_tree(repository, self._tree(repository))
            return self._result()
        branch = args[-1]
        if branch not in repository.branches or self._dirty(repository):
            return self._result(code=1)
        repository.branch, repository.head = branch, repository.branches[branch]
        self._write_tree(repository, self._tree(repository))
        return self._result()

    def _dirty(self, repository: _Repository) -> bool:
        worktree = self._scan(repository)
        for path, child_path in repository.submodules.items():
            child = self._repository_for(child_path)
            if child:
                worktree[path] = f"gitlink:{child.head}"
        return worktree != self._tree(repository)

    def _remote_object(
        self, repository: _Repository, name: str = "origin"
    ) -> _Remote | None:
        urls = repository.remotes.get(name, [])
        if not urls:
            return None
        path = self._url_path(urls[0])
        remote = self.remotes.get(str(path))
        if remote:
            return remote
        source = self._repository_for(path)
        if source:
            return _Remote(
                source.root, source.branches, source.tags, source.annotated_tags
            )
        return None

    @staticmethod
    def _url_path(url: str) -> Path:
        return Path(url.removeprefix("file://")).resolve()

    def _remote(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if not args:
            return self._result()
        if args[0] == "add":
            name, url = args[1], args[2]
            repository.remotes[name] = [url]
            repository.push_remotes[name] = [url]
            return self._result()
        if args[0] == "get-url":
            push = "--push" in args
            name = args[-1]
            urls = (repository.push_remotes if push else repository.remotes).get(name)
            return (
                self._result("\n".join(urls) + "\n") if urls else self._result(code=2)
            )
        if args[0] == "set-url":
            push = "--push" in args
            values = [arg for arg in args[1:] if not arg.startswith("-")]
            name, url = values[-2:]
            target = repository.push_remotes if push else repository.remotes
            if "--add" in args:
                target.setdefault(name, []).append(url)
            else:
                target[name] = [url]
            return self._result()
        return self._result()

    def _push(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        remote = self._remote_object(repository)
        if remote is None:
            return self._result(code=1, stderr="missing remote")
        if not args or args[-1] == "origin":
            refspec = repository.branch or ""
        else:
            refspec = args[-1]
        if refspec.startswith(":"):
            target = refspec.removeprefix(":").removeprefix("refs/heads/")
            lease = next(
                (
                    argument.split("=", 1)[1]
                    for argument in args
                    if argument.startswith("--force-with-lease=")
                ),
                None,
            )
            if lease and ":" in lease:
                expected = lease.split(":", 1)[1]
                if remote.branches.get(target) != expected:
                    return self._result(code=1)
            remote.branches.pop(target, None)
            return self._result()
        if ":" in refspec:
            source, target = refspec.split(":", 1)
            target = target.removeprefix("refs/heads/")
        else:
            source = target = refspec
        if source not in repository.branches:
            return self._result(code=1)
        only_if_absent = any(argument.endswith(":") for argument in args)
        if only_if_absent and target in remote.branches:
            return self._result(code=1)
        lease = next(
            (
                argument.split("=", 1)[1]
                for argument in args
                if argument.startswith("--force-with-lease=")
            ),
            None,
        )
        if lease and ":" in lease:
            expected = lease.split(":", 1)[1]
            if expected and remote.branches.get(target) != expected:
                return self._result(code=1)
        old = remote.branches.get(target)
        new = repository.branches[source]
        if (
            old
            and not self._is_ancestor(old, new)
            and not any(argument.startswith("--force-with-lease") for argument in args)
        ):
            return self._result(code=1)
        remote.branches[target] = new
        source_repository = self._repository_for(remote.path)
        if source_repository and not source_repository.bare:
            source_repository.objects.update(self._ancestors(new))
        repository.tracking[f"origin/{target}"] = new
        return self._result()

    def _fetch(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        remote = self._remote_object(repository)
        if remote is None:
            return self._result(code=1)
        refs = [
            argument
            for argument in args
            if not argument.startswith("-") and argument != "origin"
        ]
        if not refs:
            repository.tracking.update(
                {f"origin/{branch}": oid for branch, oid in remote.branches.items()}
            )
            for oid in remote.branches.values():
                repository.objects.update(self._ancestors(oid))
            return self._result()
        spec = refs[-1]
        if ":" in spec:
            source, _ = spec.split(":", 1)
            source = source.lstrip("+").removeprefix("refs/heads/")
            target = "origin/" + source
            if source not in remote.branches:
                return self._result(code=1)
            repository.tracking[target] = remote.branches[source]
            repository.objects.update(self._ancestors(remote.branches[source]))
            return self._result()
        branch = spec.removeprefix("refs/heads/").removeprefix("refs/tags/")
        oid = remote.branches.get(branch) or remote.tags.get(branch)
        if not oid:
            return self._result(code=1)
        repository.tracking[f"origin/{branch}"] = oid
        repository.objects.update(self._ancestors(oid))
        return self._result()

    def _clone(self, cwd: Path, args: list[str]) -> tuple[str, str, int]:
        positional = [argument for argument in args if not argument.startswith("-")]
        if len(positional) < 2:
            return self._result(code=2)
        source, target = positional[-2:]
        root = (cwd / target).resolve()
        root.mkdir(parents=True, exist_ok=True)
        source_path = self._url_path(source)
        remote = self.remotes.get(str(source_path))
        source_repo = self._repository_for(source_path) if remote is None else None
        if remote:
            branches, tags = remote.branches, remote.tags
            url = str(source_path)
        elif source_repo:
            branches, tags = source_repo.branches, source_repo.tags
            url = str(source_repo.root)
        else:
            return self._result(code=1, stderr="missing clone source")
        requested_branch = (
            self._option_value(args, "--branch")
            or (source_repo.branch if source_repo and source_repo.branch else None)
            or next(iter(branches), "main")
        )
        repository = _Repository(
            root=root,
            branch=requested_branch if requested_branch in branches else None,
            head=branches.get(requested_branch, ""),
            branches=dict(branches),
            tags=dict(tags),
            annotated_tags=set(),
            tracking={f"origin/{branch}": oid for branch, oid in branches.items()},
            remotes={"origin": [url]},
            push_remotes={"origin": [url]},
        )
        self.repositories[root] = repository
        if "--depth" in args:
            repository.objects.add(repository.head)
        else:
            for oid in (*branches.values(), *tags.values()):
                repository.objects.update(self._ancestors(oid))
        if repository.head:
            self._write_tree(repository, self._tree(repository))
            self._restore_submodules(repository)
        return self._result()

    def _restore_submodules(self, repository: _Repository) -> None:
        module_file = repository.root / ".gitmodules"
        if not module_file.exists():
            return
        for line in module_file.read_text(encoding="utf-8").splitlines():
            pass

    def _merge(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--abort" in args:
            return self._result()
        squash = "--squash" in args
        reference = (
            args[args.index("-m") - 1]
            if "-m" in args and args.index("-m") > 0
            else args[-1]
        )
        theirs = self._resolve(repository, reference)
        base = self._merge_commit_base(repository.head, theirs)
        tree = self._merge_trees(
            self.commits[base].tree, self._tree(repository), self.commits[theirs].tree
        )
        if tree is None:
            return self._result(code=1, stderr="merge conflict")
        repository.index = tree
        self._write_tree(repository, tree)
        if squash:
            return self._result()
        oid = self._new_commit((repository.head, theirs), tree, f"Merge {reference}")
        repository.objects.add(oid)
        repository.head = oid
        if repository.branch:
            repository.branches[repository.branch] = oid
        return self._result()

    def _rebase(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--abort" in args:
            return self._result()
        target = self._resolve(repository, args[-1])
        chain: list[str] = []
        cursor = repository.head
        target_ancestors = self._ancestors(target)
        while cursor not in target_ancestors:
            commit = self.commits[cursor]
            chain.append(cursor)
            if not commit.parents:
                return self._result(code=1)
            cursor = commit.parents[0]
        new_head = target
        for oid in reversed(chain):
            commit = self.commits[oid]
            base = self.commits[commit.parents[0]].tree
            tree = self._merge_trees(base, self.commits[new_head].tree, commit.tree)
            if tree is None:
                return self._result(code=1, stderr="rebase conflict")
            new_head = self._new_commit((new_head,), tree, commit.message)
        repository.head = new_head
        if repository.branch:
            repository.branches[repository.branch] = new_head
        self._write_tree(repository, self._tree(repository))
        return self._result()

    def _cherry_pick(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if (
            args
            and args[0].startswith("--")
            and args[0] in {"--abort", "--continue", "--skip"}
        ):
            return self._result()
        commit = self.commits[self._resolve(repository, args[-1])]
        base = self.commits[commit.parents[0]].tree if commit.parents else {}
        tree = self._merge_trees(base, self._tree(repository), commit.tree)
        if tree is None:
            return self._result(code=1, stderr="cherry-pick conflict")
        if "-n" in args or "--no-commit" in args:
            repository.index = tree
            self._write_tree(repository, tree)
            return self._result()
        message = commit.message + (
            f"\n(cherry picked from commit {commit.oid})" if "-x" in args else ""
        )
        oid = self._new_commit((repository.head,), tree, message)
        repository.objects.add(oid)
        repository.head = oid
        if repository.branch:
            repository.branches[repository.branch] = oid
        self._write_tree(repository, tree)
        return self._result()

    def _ancestors(self, oid: str) -> set[str]:
        seen: set[str] = set()
        pending = [oid]
        while pending:
            current = pending.pop()
            if current in seen or current not in self.commits:
                continue
            seen.add(current)
            pending.extend(self.commits[current].parents)
        return seen

    def _is_ancestor(self, first: str, second: str) -> bool:
        return first in self._ancestors(second)

    def _merge_commit_base(self, first: str, second: str) -> str:
        common = self._ancestors(first) & self._ancestors(second)
        return next(
            oid
            for oid in common
            if not any(
                oid != other and oid in self._ancestors(other) for other in common
            )
        )

    @staticmethod
    def _merge_trees(
        base: dict[str, str], ours: dict[str, str], theirs: dict[str, str]
    ) -> dict[str, str] | None:
        tree: dict[str, str] = {}
        for path in set(base) | set(ours) | set(theirs):
            before, mine, other = base.get(path), ours.get(path), theirs.get(path)
            if mine == other or other == before:
                value = mine
            elif mine == before:
                value = other
            else:
                return None
            if value is not None:
                tree[path] = value
        return tree

    def _merge_base(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--is-ancestor" in args:
            first, second = (self._resolve(repository, arg) for arg in args[-2:])
            return self._result(code=0 if self._is_ancestor(first, second) else 1)
        first, second = (self._resolve(repository, arg) for arg in args[-2:])
        return self._result(f"{self._merge_commit_base(first, second)}\n")

    def _ls_remote(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        remote = self._remote_object(repository)
        if remote is None:
            return self._result(code=1)
        refs = {
            **{f"refs/heads/{name}": oid for name, oid in remote.branches.items()},
            **{f"refs/tags/{name}": oid for name, oid in remote.tags.items()},
            **{
                f"refs/tags/{name}^{{}}": oid
                for name, oid in remote.tags.items()
                if name in remote.annotated_tags
            },
        }
        positional = [
            arg for arg in args if not arg.startswith("-") and arg != "origin"
        ]
        patterns = [
            arg if arg.startswith("refs/") else f"refs/heads/{arg}"
            for arg in positional
        ]
        if not patterns and "--heads" in args:
            patterns = ["refs/heads/*"]
        selected = [
            (ref, oid)
            for ref, oid in sorted(refs.items())
            if not patterns
            or any(fnmatch.fnmatch(ref, pattern) for pattern in patterns)
        ]
        return self._result("".join(f"{oid}\t{ref}\n" for ref, oid in selected))

    def _ls_files(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if "--others" in args:
            untracked = set(self._scan(repository)) - set(repository.index)
            ignored = set()
            gitignore = repository.root / ".gitignore"
            patterns = (
                gitignore.read_text(encoding="utf-8").splitlines()
                if gitignore.exists()
                else []
            )
            for path in untracked:
                if any(fnmatch.fnmatch(path, pattern) for pattern in patterns):
                    ignored.add(path)
            untracked -= ignored
            for root in self.repositories:
                if root != repository.root and root.is_relative_to(repository.root):
                    prefix = root.relative_to(repository.root).as_posix()
                    if prefix in repository.submodules:
                        continue
                    untracked = {
                        path for path in untracked if not path.startswith(prefix + "/")
                    }
                    untracked.add(prefix + "/")
            return self._result(
                "\0".join(sorted(untracked)) + ("\0" if untracked else "")
            )
        if "--stage" in args:
            result = []
            for path, value in sorted(repository.index.items()):
                selected = args[args.index("--") + 1 :] if "--" in args else []
                if selected and path not in selected:
                    continue
                oid = value.removeprefix("gitlink:")
                mode = "160000" if value.startswith("gitlink:") else "100644"
                result.append(
                    f"{mode} {oid if mode == '160000' else oid[:40]} 0\t{path}"
                )
            return self._result("\0".join(result) + ("\0" if result else ""))
        return self._result(
            "\0".join(sorted(repository.index)) + ("\0" if repository.index else "")
            if "-z" in args
            else "\n".join(sorted(repository.index))
            + ("\n" if repository.index else "")
        )

    def _ls_tree(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        reference = next(
            (
                arg
                for arg in args
                if not arg.startswith("-")
                and arg != "--"
                and self._can_resolve(repository, arg)
            ),
            "HEAD",
        )
        tree = self.commits[self._resolve(repository, reference)].tree
        directory = args[-1] if args[-1] != reference and args[-1] != "--" else ""
        result = []
        for path, value in sorted(tree.items()):
            if directory and not path.startswith(directory + "/") and path != directory:
                continue
            if "-r" not in args and "/" in path and path != directory:
                continue
            if "--name-only" in args:
                result.append(path)
            else:
                mode = "160000" if value.startswith("gitlink:") else "100644"
                kind = "commit" if mode == "160000" else "blob"
                oid = (
                    value.removeprefix("gitlink:")
                    if mode == "160000"
                    else hashlib.sha1(value.encode()).hexdigest()
                )
                result.append(f"{mode} {kind} {oid}\t{path}")
        separator = "\0" if "-z" in args else "\n"
        return self._result(separator.join(result) + (separator if result else ""))

    def _can_resolve(self, repository: _Repository, reference: str) -> bool:
        try:
            self._resolve(repository, reference)
            return True
        except KeyError:
            return False

    def _show(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        spec = args[-1]
        if ":" in spec:
            reference, path = spec.split(":", 1)
            tree = self.commits[self._resolve(repository, reference)].tree
            return self._result(tree.get(path, ""), code=0 if path in tree else 1)
        oid = self._resolve(repository, spec)
        commit = self.commits[oid]
        return self._result(f"{commit.oid} {commit.message}\n")

    def _log(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        refs = [arg for arg in args if ".." in arg or arg in {"HEAD"}]
        end = repository.head
        excluded: set[str] = set()
        if refs:
            base, end_ref = refs[0].split("..", 1)
            excluded = self._ancestors(self._resolve(repository, base))
            end = self._resolve(repository, end_ref)
        commits = [
            self.commits[oid]
            for oid in self._ancestors(end)
            if oid not in excluded and oid in repository.objects
        ]
        commits.sort(key=lambda commit: len(self._ancestors(commit.oid)))
        if "--reverse" not in args:
            commits.reverse()
        limit = self._option_value(args, "-n")
        if limit is None:
            numeric = next(
                (arg[1:] for arg in args if re.fullmatch(r"-\d+", arg)), None
            )
            if numeric:
                limit = numeric
        if limit:
            commits = commits[: int(limit)]
        format_arg = next((arg for arg in args if arg.startswith("--format=")), "")
        if format_arg:
            fmt = format_arg.removeprefix("--format=")
            output = ""
            for commit in commits:
                output += (
                    fmt.replace("%H", commit.oid)
                    .replace("%h", commit.oid[:7])
                    .replace("%s", commit.message.splitlines()[0])
                    .replace("%b", "\n".join(commit.message.splitlines()[1:]))
                    + "\n"
                )
            return self._result(output)
        if "--oneline" in args:
            return self._result(
                "".join(
                    f"{commit.oid[:7]} {commit.message.splitlines()[0]}\n"
                    for commit in commits
                )
            )
        if refs and not format_arg:
            return self._result("".join(commit.message + "\n" for commit in commits))
        return self._result(
            "".join(commit.message.splitlines()[0] + "\n" for commit in commits)
        )

    def _tag(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if not args or all(arg.startswith("-") for arg in args):
            return self._result(
                "\n".join(repository.tags) + ("\n" if repository.tags else "")
            )
        if "-a" in args or "-am" in args:
            tag = next(
                arg for arg in args if not arg.startswith("-") and arg != "Reviewed"
            )
        else:
            tag = next(arg for arg in args if not arg.startswith("-"))
        repository.tags[tag] = self._resolve(repository, "HEAD")
        if "-a" in args or "-am" in args:
            repository.annotated_tags.add(tag)
        return self._result()

    def _show_ref(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        refs = [
            *(f"{oid} refs/heads/{name}" for name, oid in repository.branches.items()),
            *(f"{oid} refs/tags/{name}" for name, oid in repository.tags.items()),
        ]
        return self._result("\n".join(refs) + ("\n" if refs else ""))

    def _for_each_ref(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        refs = [
            *(("heads", name, oid) for name, oid in repository.branches.items()),
            *(("tags", name, oid) for name, oid in repository.tags.items()),
        ]
        selected = [
            item
            for item in refs
            if not any(arg.startswith("refs/") for arg in args)
            or any(f"refs/{item[0]}" == arg for arg in args)
        ]
        lines = []
        for kind, name, oid in selected:
            ref = f"refs/{kind}/{name}"
            fmt = next(
                (
                    arg.removeprefix("--format=")
                    for arg in args
                    if arg.startswith("--format=")
                ),
                "",
            )
            if fmt:
                lines.append(
                    fmt.replace("%(refname:short)", name)
                    .replace("%(refname)", ref)
                    .replace("%(objectname)", oid)
                )
            else:
                lines.append(f"{oid} {ref}")
        return self._result("\n".join(lines) + ("\n" if lines else ""))

    def _restore(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        self._write_tree(repository, self._tree(repository))
        return self._result()

    def _clean(
        self, repository: _Repository, _args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        tracked = self._tree(repository)
        for path in set(self._scan(repository)) - set(tracked):
            (repository.root / path).unlink(missing_ok=True)
        return self._result()

    def _remove(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        for path in (arg for arg in args if not arg.startswith("-")):
            repository.index.pop(path, None)
            (repository.root / path).unlink(missing_ok=True)
        return self._result()

    def _update_index(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        value = next((arg for arg in args if "," in arg), "")
        if value:
            _, oid, path = value.split(",", 2)
            repository.index[path] = f"gitlink:{oid}"
        return self._result()

    def _check_ignore(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        ignored = (
            (repository.root / ".gitignore").read_text(encoding="utf-8").splitlines()
            if (repository.root / ".gitignore").exists()
            else []
        )
        path = args[-1]
        return self._result(
            code=0 if any(fnmatch.fnmatch(path, pattern) for pattern in ignored) else 1
        )

    def _check_ref_format(
        self, _repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        valid = bool(args and re.fullmatch(r"refs/(heads|tags)/[^\s~^:?*[]+", args[-1]))
        return self._result(code=0 if valid else 1)

    def _patch_id(
        self, _repository: _Repository, args: list[str], kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        del args
        data = kwargs.get("input", "")
        oid = hashlib.sha1(str(data).encode()).hexdigest()
        return self._result(f"{oid} 0000000000000000000000000000000000000000\n")

    def _cat_file(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        try:
            self._resolve(repository, args[-1])
        except KeyError:
            return self._result(code=1)
        return self._result()

    def _submodule(
        self, repository: _Repository, args: list[str], _kwargs: dict[str, Any]
    ) -> tuple[str, str, int]:
        if not args:
            return self._result()
        if args[0] == "update":
            values = self._config_values(
                repository.root / ".gitmodules", ["--get-regexp", ".*"]
            )
            for key, value in values:
                if not key.endswith(".path"):
                    continue
                path = value
                prefix = key.removesuffix(".path")
                url = next(
                    (
                        entry
                        for config_key, entry in values
                        if config_key == prefix + ".url"
                    ),
                    "",
                )
                child_path = repository.root / path
                child_repo = self._repository_for(child_path)
                if child_repo is None or child_repo.root != child_path.resolve():
                    child_path.mkdir(parents=True, exist_ok=True)
                    result = self._clone(repository.root, [url, str(child_path)])
                    if result[2]:
                        return result
                    child_repo = self._repository_for(child_path)
                if child_repo:
                    repository.submodules[path] = child_path.resolve()
                    revision = self._tree(repository)[path].removeprefix("gitlink:")
                    child_repo.objects.add(revision)
                    child_repo.head = revision
                    child_repo.branch = None
                    self._write_tree(child_repo, self.commits[revision].tree)
            return self._result()
        if args[0] != "add":
            return self._result()
        positional = [arg for arg in args[1:] if not arg.startswith("-")]
        source, target = positional[-2:]
        child = (repository.root / target).resolve()
        result = self._clone(repository.root, ["-q", source, str(child)])
        if result[2]:
            return result
        repository.submodules[target] = child
        modules = repository.root / ".gitmodules"
        with modules.open("a", encoding="utf-8") as stream:
            stream.write(
                f'[submodule "{Path(target).name}"]\n'
                f"\tpath = {target}\n\turl = {source}\n"
            )
        child_repo = self._repository_for(child)
        if child_repo:
            repository.index[target] = f"gitlink:{child_repo.head}"
        repository.index[".gitmodules"] = modules.read_text(encoding="utf-8")
        return self._result()


fake_git = CommandFakeGit()


def reset() -> None:
    """Reset shared fake repository state."""
    fake_git.reset()


def run(
    command: list[str] | tuple[str, ...],
    **kwargs: Any,
) -> subprocess.CompletedProcess[Any]:
    """Execute a command against the shared fake Git environment."""
    return fake_git.run(command, **kwargs)


def prepare(path: Path, *args: str) -> str:
    """Prepare fake repository state and return stripped command output."""
    return run(
        ["git", *args],
        cwd=path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def client(*args: Any, **kwargs: Any) -> GitClient:
    """Create a real Git adapter backed by the shared in-process runner."""
    return GitClient(*args, command_runner=run, **kwargs)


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
