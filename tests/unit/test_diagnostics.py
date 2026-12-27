"""Tests for debug tracing and dry-run helpers."""

import logging

from bb_remediate.diagnostics import traced


@traced
class _Sample:
    def outer(self, value: int) -> int:
        return self.inner(value) + 1

    def inner(self, value: int) -> int:
        return value * 2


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
