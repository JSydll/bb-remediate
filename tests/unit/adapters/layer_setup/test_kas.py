"""Tests for the kas setup adapter."""

from pathlib import Path

import pytest

from bb_remediate.adapters.layer_setup.kas import KasConfig
from tests.helpers import fake_git


@pytest.fixture
def kas_setup(tmp_path: Path) -> tuple[Path, Path, Path, str, str]:
    product = tmp_path / "product"
    layer = tmp_path / "sources" / "meta-example"
    product.mkdir()
    layer.mkdir(parents=True)
    for path in (product, layer):
        fake_git.prepare(path, "init", "-q")
        fake_git.prepare(path, "config", "user.email", "test@example.com")
        fake_git.prepare(path, "config", "user.name", "Test")
    (layer / "recipe").write_text("first", encoding="utf-8")
    fake_git.prepare(layer, "add", "recipe")
    fake_git.prepare(layer, "commit", "-qm", "first")
    first = fake_git.prepare(layer, "rev-parse", "HEAD")
    (layer / "recipe").write_text("second", encoding="utf-8")
    fake_git.prepare(layer, "commit", "-qam", "second")
    second = fake_git.prepare(layer, "rev-parse", "HEAD")
    fake_git.prepare(layer, "checkout", "-q", "--detach", first)
    config = product / "kas.yml"
    config.write_text(
        "header:\n  version: 14\n"
        "repos:\n  meta-example:\n"
        "    url: 'https://example.com/meta.git' # retain comment\n"
        f"    commit: '{first}'\n"
        "    layers:\n      .:\n",
        encoding="utf-8",
    )
    fake_git.prepare(product, "add", "kas.yml")
    fake_git.prepare(product, "commit", "-qm", "add kas config")
    return product, layer, config, first, second


def test_kas_pin_updates_only_commit_and_can_be_committed(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = kas_setup
    client = fake_git.client()
    setup = KasConfig(client, config, layer.parent)
    assert setup.validate_base(product, layer) == first
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    assert setup.pin(product, layer, base_revision=first, target_revision=second) == [
        Path("kas.yml")
    ]
    assert "# retain comment" in config.read_text(encoding="utf-8")
    assert client.commit(product, "Update layer", paths=[Path("kas.yml")])
    assert setup.validate_base(product, layer) == second


def test_kas_synchronizes_to_declared_revision(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = kas_setup
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)

    KasConfig(fake_git.client(), config, layer.parent).synchronize(product, layer)

    assert fake_git.prepare(layer, "rev-parse", "HEAD") == first


def test_kas_reports_declared_tracked_branch(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, _, _ = kas_setup
    text = config.read_text(encoding="utf-8").replace(
        "    url:",
        "    branch: scarthgap\n    url:",
    )
    config.write_text(text, encoding="utf-8")

    assert (
        KasConfig(fake_git.client(), config, layer.parent).get_tracked_branch(
            product, layer
        )
        == "scarthgap"
    )


def test_kas_synchronize_rejects_dirty_layer(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, _, second = kas_setup
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    (layer / "recipe").write_text("local edits", encoding="utf-8")

    with pytest.raises(RuntimeError, match="uncommitted changes"):
        KasConfig(fake_git.client(), config, layer.parent).synchronize(product, layer)

    assert fake_git.prepare(layer, "rev-parse", "HEAD") == second
    assert (layer / "recipe").read_text(encoding="utf-8") == "local edits"


@pytest.mark.parametrize(
    "extra",
    [
        "  includes:\n    - repo: other\n      file: config.yml\n",
        "overrides:\n  repos: {}\n",
    ],
)
def test_kas_rejects_cross_repo_includes_and_overrides(
    kas_setup: tuple[Path, Path, Path, str, str], extra: str
) -> None:
    product, layer, config, _, _ = kas_setup
    original = config.read_text(encoding="utf-8")
    if extra.startswith("  includes"):
        config.write_text(
            original.replace("  version: 14\n", "  version: 14\n" + extra)
        )
    else:
        config.write_text(original + extra)
    with pytest.raises((RuntimeError, TypeError), match="includes|overrides"):
        KasConfig(fake_git.client(), config, layer.parent).get_declared_revision(
            product, layer
        )


def test_kas_updates_last_effective_included_pin(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = kas_setup
    directory = product / "config"
    directory.mkdir()
    base = directory / "base.yml"
    pin = directory / "pin.yml"
    base.write_text(
        "header:\n  version: 14\nrepos:\n  meta-example:\n"
        "    url: 'https://example.com/meta.git'\n"
        f"    commit: '{first}'\n",
        encoding="utf-8",
    )
    pin.write_text(
        "header:\n  version: 14\nrepos:\n  meta-example:\n"
        f"    commit: '{first}' # effective pin\n",
        encoding="utf-8",
    )
    config.write_text(
        "header:\n  version: 14\n"
        "  includes:\n    - config/base.yml\n    - config/pin.yml\n"
        "repos:\n  meta-example:\n    layers:\n      .:\n",
        encoding="utf-8",
    )
    fake_git.prepare(product, "add", "kas.yml", "config")
    fake_git.prepare(product, "commit", "-qm", "add includes")
    setup = KasConfig(fake_git.client(), config, layer.parent)
    assert setup.validate_base(product, layer) == first
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    assert setup.pin(product, layer, base_revision=first, target_revision=second) == [
        Path("config/pin.yml")
    ]
    assert f"'{first}'" in base.read_text(encoding="utf-8")
    assert f"'{second}' # effective pin" in pin.read_text(encoding="utf-8")


def test_kas_rejects_branch_constraint(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, _, _ = kas_setup
    text = config.read_text(encoding="utf-8").replace(
        "    layers:\n", "    branch: stable\n    layers:\n"
    )
    config.write_text(text, encoding="utf-8")
    with pytest.raises(RuntimeError, match="constrained"):
        KasConfig(fake_git.client(), config, layer.parent).get_declared_revision(
            product, layer
        )


def test_kas_pin_rejects_unrelated_product_changes(
    kas_setup: tuple[Path, Path, Path, str, str],
) -> None:
    product, layer, config, first, second = kas_setup
    setup = KasConfig(fake_git.client(), config, layer.parent)
    fake_git.prepare(layer, "checkout", "-q", "--detach", second)
    (product / "unrelated").write_text("change", encoding="utf-8")
    before = config.read_text(encoding="utf-8")
    with pytest.raises(RuntimeError, match="worktrees must be clean"):
        setup.pin(product, layer, base_revision=first, target_revision=second)
    assert config.read_text(encoding="utf-8") == before
