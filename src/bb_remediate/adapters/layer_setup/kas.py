"""Safely update simple, single-file kas layer declarations."""

import io
import re
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from ruamel.yaml.events import AliasEvent

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import LayerSetup, LayerSetupNotFound


class KasConfig(LayerSetup):
    """Manage a kas declaration in an explicitly selected configuration file.

    Includes and overrides can change the effective source of a pin, so they
    are rejected until their complete resolution can be verified.
    """

    def __init__(self, git: GitClient, config_path: Path, work_dir: Path) -> None:
        self.git = git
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
        _, entry, _ = self._entry(product_root, repo)
        revision = entry.get("commit")
        if not isinstance(revision, str) or not revision:
            raise RuntimeError("Kas repository has no explicit commit")
        return revision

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
        document, entry, original = self._entry(product_root, repo)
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
        yaml.dump(document, output)
        if self.config_path.read_text(encoding="utf-8") != original:
            raise RuntimeError("Kas file changed during pinning")
        self.config_path.write_text(output.getvalue(), encoding="utf-8")
        if self.get_declared_revision(product_root, repo) != target_revision:
            raise RuntimeError("Failed to verify updated kas declaration")
        return [self.config_path.relative_to(product_root.resolve())]

    def _entry(self, product_root: Path, repo: Path) -> tuple[Any, Any, str]:
        root = product_root.resolve()
        repo = repo.resolve()
        self._validate_worktree_roots(root, repo)
        self._validate_config_path(root)
        original = self.config_path.read_text(encoding="utf-8")
        document = self._load_document(original)
        repos = self._validate_document(document)
        entry = self._find_repo_entry(repos, repo)
        self._validate_repo_entry(document, entry)
        return document, entry, original

    def _validate_worktree_roots(self, root: Path, repo: Path) -> None:
        if (
            self.git.repository_root(root) != root
            or self.git.repository_root(repo) != repo
        ):
            raise RuntimeError("Expected Git worktree roots for product and layer")

    def _validate_config_path(self, root: Path) -> None:
        try:
            self.config_path.relative_to(root)
        except ValueError as exc:
            raise RuntimeError(
                "Kas configuration is outside the product worktree"
            ) from exc
        if self.git.repository_root(self.config_path.parent) != root:
            raise RuntimeError("Kas configuration belongs to a different repository")
        if not self.git.is_tracked(root, self.config_path.relative_to(root)):
            raise RuntimeError(
                "Kas configuration is not tracked by the product repository"
            )

    def _load_document(self, original: str) -> Any:
        yaml = YAML()
        yaml.preserve_quotes = True
        try:
            if any(isinstance(event, AliasEvent) for event in yaml.parse(original)):
                raise RuntimeError("Kas YAML aliases are not supported")
            return yaml.load(original)
        except YAMLError as exc:
            raise RuntimeError(
                f"Invalid kas configuration: {self.config_path}"
            ) from exc

    def _validate_document(self, document: Any) -> dict[Any, Any]:
        if not isinstance(document, dict) or not isinstance(
            document.get("header"), dict
        ):
            raise TypeError("Invalid kas configuration header")
        if document["header"].get("includes") or document.get("overrides"):
            raise RuntimeError("Kas includes and overrides are not supported")
        repos = document.get("repos")
        if not isinstance(repos, dict):
            raise TypeError("Kas configuration has no repositories")
        return repos

    def _find_repo_entry(self, repos: dict[Any, Any], repo: Path) -> Any:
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
                matches.append(entry)
        if not matches:
            raise LayerSetupNotFound("Kas repository declaration is missing")
        if len(matches) != 1:
            raise RuntimeError("Kas repository declaration is ambiguous")
        return matches[0]

    def _validate_repo_entry(self, document: Any, entry: Any) -> None:
        defaults = document.get("defaults", {})
        if not isinstance(defaults, dict) or not isinstance(
            defaults.get("repos", {}), dict
        ):
            raise TypeError("Invalid kas repository defaults")
        repo_defaults = defaults.get("repos", {})
        if any(
            entry.get(key, repo_defaults.get(key))
            for key in ("branch", "tag", "refspec", "patches")
        ) or entry.get("signed"):
            raise RuntimeError(
                "Kas constrained or patched repositories are not supported"
            )
