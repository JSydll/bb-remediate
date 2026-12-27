"""Tests for debug tracing and dry-run helpers."""

import logging
from pathlib import Path
from types import SimpleNamespace

from bb_remediate.diagnostics import skip_in_dry_run, traced, write_file

_CONFIG = SimpleNamespace(dry_run=True)


@traced
class _Sample:
    def __init__(self, dry_run: bool = False) -> None:
        self.config = _CONFIG if dry_run else None

    def outer(self, value: int) -> int:
        return self.inner(value) + 1

    def inner(self, value: int) -> int:
        return value * 2

    @skip_in_dry_run(False)
    def write(self, name: str) -> bool:
        return True


def test_traced_logs_nested_calls_with_arguments_and_results(caplog):
    with caplog.at_level(logging.DEBUG):
        assert _Sample().outer(2) == 5

    assert [r.getMessage() for r in caplog.records] == [
        "-> _Sample.outer(value=2)",
        "  -> _Sample.inner(value=2)",
        "  <- _Sample.inner: 4",
        "<- _Sample.outer: 5",
    ]


def test_traced_is_silent_above_debug(caplog):
    with caplog.at_level(logging.WARNING):
        _Sample().outer(1)

    assert not caplog.records


def test_skip_in_dry_run_returns_default_and_logs(caplog):
    with caplog.at_level(logging.DEBUG):
        assert _Sample(dry_run=True).write("x") is False
        assert _Sample().write("x") is True

    assert "DRY-RUN: skipped" in caplog.text


def test_write_file_is_skipped_in_dry_run(tmp_path: Path):
    target = tmp_path / "nested" / "file.txt"

    assert write_file(target, "data", _CONFIG) is False
    assert not target.parent.exists()

    assert write_file(target, "data", atomic=True) is True
    assert target.read_text(encoding="utf-8") == "data"
