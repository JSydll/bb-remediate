"""Shared test fixtures."""

from pathlib import Path

import pytest


@pytest.fixture
def repository_root(pytestconfig: pytest.Config) -> Path:
    return pytestconfig.rootpath


@pytest.fixture
def patch_order_filename(monkeypatch: pytest.MonkeyPatch) -> str:
    filename = "test-order.json"
    monkeypatch.setattr("bb_remediate.remediator._PATCH_ORDER_FILE", filename)
    return filename
