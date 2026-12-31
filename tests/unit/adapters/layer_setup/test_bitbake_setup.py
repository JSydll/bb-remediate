"""Tests for bitbake-setup source pins."""

import json
import subprocess
from pathlib import Path

import pytest

from bb_remediate.adapters.git_client import GitClient
from bb_remediate.adapters.layer_setup.bitbake_setup import BitbakeSetupConfig


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=path, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def setup_files(tmp_path: Path) -> tuple[Path, Path, Path, str, str]:
    product = tmp_path / "product"
    layer = tmp_path / "layers" / "meta-example"
    product.mkdir()
    layer.mkdir(parents=True)
    for path in (product, layer):
        git(path, "init", "-q")
        git(path, "config", "user.email", "test@example.com")
        git(path, "config", "user.name", "Test")
    (layer / "recipe").write_text("first", encoding="utf-8")
    git(layer, "add", "recipe")
    git(layer, "commit", "-qm", "first")
    first = git(layer, "rev-parse", "HEAD")
    (layer / "recipe").write_text("second", encoding="utf-8")
    git(layer, "commit", "-qam", "second")
    second = git(layer, "rev-parse", "HEAD")
    git(layer, "checkout", "-q", "--detach", first)
    config = product / "product.conf.json"
    data = {
        "sources": {
            "meta-example": {
                "git-remote": {
                    "uri": "https://example.com/meta.git",
                    "rev": first,
                }
            }
        },
        "description": "retained",
    }
    config.write_text(json.dumps(data, indent=4) + "\n", encoding="utf-8")
    git(product, "add", config.name)
    git(product, "commit", "-qm", "add sources")
    return product, layer, config, first, second


def test_bitbake_setup_pins_source(
    setup_files: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = setup_files
    client = GitClient()
    setup = BitbakeSetupConfig(client, config, layer.parent)
    assert setup.validate_base(product, layer) == first
    git(layer, "checkout", "-q", "--detach", second)
    paths = setup.pin(product, layer, base_revision=first, target_revision=second)
    assert client.commit(product, "Update layer", paths=paths)
    assert setup.validate_base(product, layer) == second
    assert json.loads(config.read_text(encoding="utf-8"))["description"] == "retained"


def test_bitbake_setup_synchronizes_to_declared_revision(
    setup_files: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = setup_files
    git(layer, "checkout", "-q", "--detach", second)

    BitbakeSetupConfig(GitClient(), config, layer.parent).synchronize(product, layer)

    assert git(layer, "rev-parse", "HEAD") == first


def test_bitbake_setup_has_no_tracked_branch(
    setup_files: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, _, _ = setup_files

    assert (
        BitbakeSetupConfig(GitClient(), config, layer.parent).get_tracked_branch(
            product, layer
        )
        is None
    )


def test_bitbake_setup_resolves_embedded_source_overrides(
    setup_files: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = setup_files
    source = json.loads(config.read_text(encoding="utf-8"))
    override = {
        "git-remote": {"uri": "https://example.com/downstream.git", "rev": first}
    }
    config.write_text(
        json.dumps(
            {
                "data": source,
                "source-overrides": {"sources": {"meta-example": override}},
            },
            indent=4,
        )
        + "\n",
        encoding="utf-8",
    )
    git(product, "add", config.name)
    git(product, "commit", "-qm", "override source")
    setup = BitbakeSetupConfig(GitClient(), config, layer.parent)
    assert setup.validate_base(product, layer) == first
    git(layer, "checkout", "-q", "--detach", second)
    setup.pin(product, layer, base_revision=first, target_revision=second)
    data = json.loads(config.read_text(encoding="utf-8"))
    assert (
        data["source-overrides"]["sources"]["meta-example"]["git-remote"]["rev"]
        == second
    )
    assert data["data"]["sources"]["meta-example"]["git-remote"]["rev"] == first


def test_bitbake_setup_rejects_branch_constraint(
    setup_files: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, _, _ = setup_files
    data = json.loads(config.read_text(encoding="utf-8"))
    data["sources"]["meta-example"]["git-remote"]["branch"] = "stable"
    config.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="branch-constrained"):
        BitbakeSetupConfig(GitClient(), config, layer.parent).get_declared_revision(
            product, layer
        )
