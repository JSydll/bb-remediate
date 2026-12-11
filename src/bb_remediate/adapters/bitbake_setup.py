"""Update explicitly selected bitbake-setup source declarations."""

import json
import re
from pathlib import Path
from typing import Any

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup import LayerSetupNotFound


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


class BitbakeSetup:
    """Manage a source in an explicitly selected bitbake-setup JSON file.

    The selected file must be the authoritative configuration, not a generated
    fixed-revisions snapshot. Separate external overrides are not resolved.
    """

    def __init__(self, git: GitClient, config_path: Path, layer_dir: Path) -> None:
        self.git = git
        self.config_path = config_path.resolve()
        self.layer_dir = layer_dir.resolve()

    def declared_revision(self, product_root: Path, repo: Path) -> str:
        """Return the effective source revision declared for a repository.

        Args:
            product_root: Root of the repository containing the JSON file.
            repo: Root of the layer repository.

        Returns:
            The configured Git revision.

        Raises:
            RuntimeError: If the declaration cannot be identified safely.
        """
        _, remote, _ = self._entry(product_root, repo)
        revision = remote.get("rev")
        if not isinstance(revision, str) or not revision:
            raise RuntimeError("bitbake-setup source has no revision")
        return revision

    def validate_base(self, product_root: Path, repo: Path) -> str:
        """Verify that clean worktrees match the source declaration.

        Args:
            product_root: Root of the repository containing the JSON file.
            repo: Root of the layer repository.

        Returns:
            The full checked-out base commit.

        Raises:
            RuntimeError: If the declaration or worktrees are unsafe.
        """
        revision = self.declared_revision(product_root, repo)
        if not self.git.is_clean(product_root) or not self.git.is_clean(repo):
            raise RuntimeError("Product and layer worktrees must be clean")
        base = self.git.head_commit(repo)
        if self.git.resolve_commit(repo, revision) != base:
            raise RuntimeError(
                "Layer checkout does not match bitbake-setup declaration"
            )
        return base

    def remote_url(self, product_root: Path, repo: Path) -> str:
        """Return the unique remote declared for the layer repository.

        Args:
            product_root: Root of the repository containing the JSON file.
            repo: Root of the layer repository.

        Returns:
            The configured Git URL.

        Raises:
            RuntimeError: If the declaration cannot be identified safely.
        """
        _, remote, _ = self._entry(product_root, repo)
        if remote.get("uri"):
            return remote["uri"]
        return next(iter(remote["remotes"].values()))["uri"]

    def pin(
        self,
        product_root: Path,
        repo: Path,
        *,
        base_revision: str,
        target_revision: str,
    ) -> list[Path]:
        """Update the source revision in the selected JSON file.

        Args:
            product_root: Root of the repository containing the JSON file.
            repo: Root of the layer repository.
            base_revision: Previously verified commit.
            target_revision: Full commit ID checked out in the layer.

        Returns:
            Product-repository-relative path to the changed configuration.

        Raises:
            RuntimeError: If the file, checkout or index is unsafe.
        """
        if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", target_revision):
            raise RuntimeError("bitbake-setup target must be a full Git object ID")
        document, remote, original = self._entry(product_root, repo)
        revision = remote.get("rev")
        if (
            not isinstance(revision, str)
            or self.git.resolve_commit(repo, revision) != base_revision
        ):
            raise RuntimeError(
                "bitbake-setup declaration changed since base validation"
            )
        if not self.git.is_clean(product_root) or not self.git.is_clean(repo):
            raise RuntimeError("Product and layer worktrees must be clean")
        if self.git.head_commit(repo) != target_revision:
            raise RuntimeError("Layer checkout is not at the target commit")
        remote["rev"] = target_revision
        indentation = re.search(r"\n([ \t]+)\S", original)
        indent = indentation.group(1) if indentation else None
        output = json.dumps(document, indent=indent, ensure_ascii=False)
        if original.endswith("\n"):
            output += "\n"
        if self.config_path.read_text(encoding="utf-8") != original:
            raise RuntimeError("bitbake-setup file changed during pinning")
        self.config_path.write_text(output, encoding="utf-8")
        if self.declared_revision(product_root, repo) != target_revision:
            raise RuntimeError("Failed to verify updated bitbake-setup declaration")
        return [self.config_path.relative_to(product_root.resolve())]

    def _entry(self, product_root: Path, repo: Path) -> tuple[Any, Any, str]:
        root = product_root.resolve()
        repo = repo.resolve()
        if (
            self.git.repository_root(root) != root
            or self.git.repository_root(repo) != repo
        ):
            raise RuntimeError("Expected Git worktree roots for product and layer")
        try:
            self.config_path.relative_to(root)
        except ValueError as exc:
            raise RuntimeError(
                "bitbake-setup configuration is outside product"
            ) from exc
        if self.git.repository_root(self.config_path.parent) != root:
            raise RuntimeError(
                "bitbake-setup configuration belongs to another repository"
            )
        if not self.git.is_tracked(root, self.config_path.relative_to(root)):
            raise RuntimeError("bitbake-setup configuration is not tracked by product")
        if self.config_path.name == "sources-fixed-revisions.json":
            raise RuntimeError(
                "Generated fixed-revisions snapshots are not authoritative"
            )
        original = self.config_path.read_text(encoding="utf-8")
        try:
            document = json.loads(original, object_pairs_hook=_unique_object)
        except ValueError as exc:
            raise RuntimeError("Invalid bitbake-setup JSON") from exc
        if not isinstance(document, dict):
            raise TypeError("Invalid bitbake-setup configuration")
        if "data" in document:
            data = document["data"]
            override_config = document.get("source-overrides", {})
            if not isinstance(override_config, dict):
                raise TypeError("Invalid bitbake-setup source overrides")
            overrides = override_config.get("sources", {})
            if not isinstance(data, dict) or not isinstance(overrides, dict):
                raise TypeError("Invalid bitbake-setup source overrides")
        else:
            data = document
            overrides = {}
        sources = data.get("sources")
        if not isinstance(sources, dict):
            raise TypeError("bitbake-setup configuration has no sources")
        matches = []
        for name, source in sources.items():
            if name in overrides:
                source = overrides[name]
            if not isinstance(source, dict):
                raise TypeError("Invalid bitbake-setup source")
            path = source.get("path", name)
            if not isinstance(path, str):
                raise TypeError("Invalid bitbake-setup source path")
            if (self.layer_dir / path).resolve() == repo:
                matches.append(source)
        if not matches:
            raise LayerSetupNotFound("bitbake-setup source is missing")
        if len(matches) != 1:
            raise RuntimeError("bitbake-setup source is ambiguous")
        source = matches[0]
        remote = source.get("git-remote")
        if not isinstance(remote, dict) or source.get("local"):
            raise RuntimeError("bitbake-setup source is not a remote Git repository")
        if remote.get("branch"):
            raise RuntimeError(
                "bitbake-setup branch-constrained sources are not supported"
            )
        remotes = remote.get("remotes", {})
        if not isinstance(remotes, dict):
            raise TypeError("Invalid bitbake-setup remotes")
        if any(
            not isinstance(value, dict)
            or not isinstance(value.get("uri"), str)
            or not value["uri"]
            for value in remotes.values()
        ):
            raise RuntimeError("Invalid bitbake-setup remote URL")
        urls = [remote["uri"]] if remote.get("uri") else []
        urls.extend(value["uri"] for value in remotes.values())
        if len(urls) != 1 or not isinstance(urls[0], str):
            raise RuntimeError("bitbake-setup source must have one unambiguous remote")
        return document, remote, original
