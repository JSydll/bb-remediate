"""Fixtures shared by layer and recipe revision strategy tests."""

import subprocess
from pathlib import Path

import pytest

from bb_remediate.workspace import Workspace


@pytest.fixture
def revision_repositories(tmp_path: Path) -> tuple[Workspace, Path, str, str]:
    """Create a product with a pinned layer and an available newer commit."""

    def git(path: Path, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=path, check=True, capture_output=True, text=True
        ).stdout.strip()

    source = tmp_path / "source"
    product = tmp_path / "product"
    source.mkdir()
    product.mkdir()
    for path in (source, product):
        git(path, "init", "-q")
        git(path, "config", "user.email", "test@example.com")
        git(path, "config", "user.name", "Test")
    (source / "curl.bb").write_text("old", encoding="utf-8")
    git(source, "add", "curl.bb")
    git(source, "commit", "-qm", "old")
    first = git(source, "rev-parse", "HEAD")
    (source / "curl.bb").write_text("fixed", encoding="utf-8")
    git(source, "commit", "-qam", "fixed")
    target = git(source, "rev-parse", "HEAD")
    git(
        product,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "add",
        "-q",
        str(source),
        "layers/meta",
    )
    layer = product / "layers/meta"
    git(layer, "checkout", "-q", "--detach", first)
    git(product, "add", ".gitmodules", "layers/meta")
    git(product, "commit", "-qm", "add layer")
    return Workspace(product, product, product / ".state", {}), layer, first, target
