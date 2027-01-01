"""Shared test fixtures."""

from pathlib import Path

import pytest

from tests.helpers import fake_git


@pytest.fixture(autouse=True)
def reset_fake_git() -> None:
    """Reset shared fake repository state between tests."""
    fake_git.reset()


@pytest.fixture
def repository_root(pytestconfig: pytest.Config) -> Path:
    return pytestconfig.rootpath


@pytest.fixture
def patch_order_filename(monkeypatch: pytest.MonkeyPatch) -> str:
    filename = "test-order.json"
    monkeypatch.setattr("bb_remediate.remediator._PATCH_ORDER_FILE", filename)
    return filename
