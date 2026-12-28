"""Safely update kas layer declarations and same-repository includes."""

import copy
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from ruamel.yaml.events import AliasEvent

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import LayerSetup, LayerSetupNotFound
from bb_remediate.diagnostics import write_file


@dataclass
class _KasFile:
    path: Path
    contents: str
    document: dict[str, Any]


def _merge(target: dict[str, Any], source: dict[str, Any]) -> None:
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _merge(target[key], value)
        else:
            target[key] = copy.deepcopy(value)


class KasConfig(LayerSetup):
    """Manage a kas declaration in an explicitly selected configuration file.

    Same-repository includes are resolved in kas merge order. Cross-repository
    includes and overrides are rejected rather than editing the wrong pin.
    """

    def __init__(self, git: GitClient, config_path: Path, work_dir: Path) -> None:
        super().__init__(git)
        self.config_path = config_path.resolve()
        self.work_dir = work_dir.resolve()

    def get_declared_revision(self, product_root: Path, repo: Path) -> str:
        """Return the revision declared for a repository.

        Args:
            product_root: Root of the repository containing the kas file.
            repo: Root of the layer repository.

        Returns:
            The configured commit or reference.

        Raises:
            RuntimeError: If the declaration cannot be identified safely.
        """
        _, entry, _, _ = self._entry(product_root, repo)
        revision = entry.get("commit")
        if not isinstance(revision, str) or not revision:
            raise RuntimeError("Kas repository has no explicit commit")
        return revision

    def get_tracked_branch(self, product_root: Path, repo: Path) -> str | None:
        """Return the branch declared for a kas repository, if present.

        Args:
            product_root: Root of the repository containing the kas file.
            repo: Root of the layer repository.

        Returns:
            The declared branch name, or ``None`` when no branch is declared.
        """
        root = product_root.resolve()
        repo = repo.resolve()
        self._validate_worktree_roots(root, repo)
        files = self._load_files(root, self.config_path, ())
        repos, _, _ = self._merge_files(files)
        _, entry = self._find_repo_entry(repos, repo)
        branch = entry.get("branch")
        return branch if isinstance(branch, str) and branch else None

    def get_remote_url(self, product_root: Path, repo: Path) -> str:
        """Return the effective remote declared for the layer repository.

        Args:
            product_root: Root of the repository containing the kas file.
            repo: Root of the layer repository.

        Returns:
            The effective configured Git URL.

        Raises:
            RuntimeError: If the declaration cannot be identified safely.
        """
        _, _, _, effective = self._entry(product_root, repo)
        return effective["url"]

    def validate_base(self, product_root: Path, repo: Path) -> str:
        """Verify that clean worktrees match the kas declaration.

        Args:
            product_root: Root of the repository containing the kas file.
            repo: Root of the layer repository.

        Returns:
            The full checked-out base commit.

        Raises:
            RuntimeError: If the declaration or worktrees are unsafe.
        """
        revision = self.get_declared_revision(product_root, repo)
        if not self.git.is_clean(product_root) or not self.git.is_clean(repo):
            raise RuntimeError("Product and layer worktrees must be clean")
        base = self.git.head_commit(repo)
        if self.git.head_commit_at_ref(repo, revision) != base:
            raise RuntimeError("Layer checkout does not match kas declaration")
        return base

    def pin(
        self,
        product_root: Path,
        repo: Path,
        *,
        base_revision: str,
        target_revision: str,
    ) -> list[Path]:
        """Update the selected kas commit while preserving the other settings.

        Args:
            product_root: Root of the repository containing the kas file.
            repo: Root of the layer repository.
            base_revision: Previously verified commit.
            target_revision: Full commit ID checked out in the layer.

        Returns:
            Product-repository-relative path to the changed kas file.

        Raises:
            RuntimeError: If the file, checkout or index is unsafe.
        """
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", target_revision):
            raise RuntimeError("Kas target must be a full Git object ID")
        source, entry, files, _ = self._entry(product_root, repo)
        revision = entry.get("commit")
        if (
            not isinstance(revision, str)
            or self.git.head_commit_at_ref(repo, revision) != base_revision
        ):
            raise RuntimeError("Kas declaration changed since base validation")
        if not self.git.is_clean(product_root) or not self.git.is_clean(repo):
            raise RuntimeError("Product and layer worktrees must be clean")
        if self.git.head_commit(repo) != target_revision:
            raise RuntimeError("Layer checkout is not at the target commit")
        entry["commit"] = target_revision
        yaml = YAML()
        yaml.preserve_quotes = True
        output = io.StringIO()
        yaml.dump(source.document, output)
        if any(f.path.read_text(encoding="utf-8") != f.contents for f in files):
            raise RuntimeError("Kas configuration changed during pinning")
        if not write_file(source.path, output.getvalue(), self.git.config):
            return [source.path.relative_to(product_root.resolve())]
        if self.get_declared_revision(product_root, repo) != target_revision:
            raise RuntimeError("Failed to verify updated kas declaration")
        return [source.path.relative_to(product_root.resolve())]

    def _entry(
        self, product_root: Path, repo: Path
    ) -> tuple[_KasFile, dict[str, Any], list[_KasFile], dict[str, Any]]:
        root = product_root.resolve()
        repo = repo.resolve()
        self._validate_worktree_roots(root, repo)
        files = self._load_files(root, self.config_path, ())
        repos, defaults, origins = self._merge_files(files)
        name, entry = self._find_repo_entry(repos, repo)
        self._validate_repo_entry(defaults, entry)
        if name not in origins:
            raise RuntimeError("Kas repository has no explicit commit")
        source, source_entry = origins[name]
        return source, source_entry, files, entry

    def _validate_worktree_roots(self, root: Path, repo: Path) -> None:
        if (
            self.git.repository_root(root) != root
            or self.git.repository_root(repo) != repo
        ):
            raise RuntimeError("Expected Git worktree roots for product and layer")

    def _merge_files(
        self, files: list[_KasFile]
    ) -> tuple[
        dict[str, Any],
        dict[str, Any],
        dict[str, tuple[_KasFile, dict[str, Any]]],
    ]:
        repos: dict[str, Any] = {}
        defaults: dict[str, Any] = {}
        origins: dict[str, tuple[_KasFile, dict[str, Any]]] = {}
        for kas_file in files:
            document = kas_file.document
            file_repos = document.get("repos", {})
            file_defaults = document.get("defaults", {})
            if not isinstance(file_repos, dict) or not isinstance(file_defaults, dict):
                raise TypeError("Invalid kas repository configuration")
            for name, value in file_repos.items():
                if isinstance(value, dict) and "commit" in value:
                    origins[name] = (kas_file, value)
                elif not isinstance(value, dict):
                    origins.pop(name, None)
            _merge(repos, file_repos)
            _merge(defaults, file_defaults)
        return repos, defaults, origins

    def _find_repo_entry(
        self, repos: dict[str, Any], repo: Path
    ) -> tuple[str, dict[str, Any]]:
        matches = []
        for name, entry in repos.items():
            if not isinstance(name, str) or not isinstance(entry, dict):
                continue
            if not isinstance(entry.get("url"), str) or not entry["url"]:
                continue
            if entry.get("type", "git") != "git" or entry.get("patches"):
                continue
            path = entry.get("path", entry.get("name", name))
            if not isinstance(path, str):
                raise TypeError("Invalid kas repository path")
            if (self.work_dir / path).resolve() == repo:
                matches.append((name, entry))
        if not matches:
            raise LayerSetupNotFound("Kas repository declaration is missing")
        if len(matches) != 1:
            raise RuntimeError("Kas repository declaration is ambiguous")
        return matches[0]

    def _validate_repo_entry(
        self, defaults: dict[str, Any], entry: dict[str, Any]
    ) -> None:
        if not isinstance(defaults.get("repos", {}), dict):
            raise TypeError("Invalid kas repository defaults")
        repo_defaults = defaults.get("repos", {})
        if any(
            entry.get(key, repo_defaults.get(key))
            for key in ("branch", "tag", "refspec", "patches")
        ) or entry.get("signed"):
            raise RuntimeError(
                "Kas constrained or patched repositories are not supported"
            )

    def _load_document(self, path: Path, contents: str) -> dict[str, Any]:
        yaml = YAML()
        yaml.preserve_quotes = True
        try:
            if any(isinstance(event, AliasEvent) for event in yaml.parse(contents)):
                raise RuntimeError("Kas YAML aliases are not supported")
            document = yaml.load(contents)
        except YAMLError as exc:
            raise RuntimeError(f"Invalid kas configuration: {path}") from exc
        if not isinstance(document, dict) or not isinstance(
            document.get("header"), dict
        ):
            raise TypeError("Invalid kas configuration header")
        return document

    def _load_files(
        self, root: Path, path: Path, parents: tuple[Path, ...]
    ) -> list[_KasFile]:
        path = path.resolve()
        try:
            relative = path.relative_to(root)
        except ValueError as exc:
            raise RuntimeError("Kas include is outside the product worktree") from exc
        if path in parents:
            raise RuntimeError(f"Circular kas include: {relative}")
        if self.git.repository_root(path.parent) != root:
            raise RuntimeError("Kas configuration belongs to a different repository")
        if not self.git.is_tracked(root, relative):
            raise RuntimeError(
                "Kas configuration is not tracked by the product repository"
            )
        original = path.read_text(encoding="utf-8")
        document = self._load_document(path, original)
        if document.get("overrides"):
            raise RuntimeError("Kas overrides are not supported")
        includes = document["header"].get("includes", [])
        if not isinstance(includes, list):
            raise TypeError("Invalid kas includes")
        files = []
        for include in includes:
            if isinstance(include, dict):
                raise TypeError("Cross-repository kas includes are not supported")
            if not isinstance(include, str):
                raise TypeError("Invalid kas include")
            files.extend(self._load_files(root, root / include, (*parents, path)))
        files.append(_KasFile(path, original, document))
        return files
