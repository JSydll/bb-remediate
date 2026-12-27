"""Debug tracing helpers shared across the workflow.

Tracing logs the function call chain and key data on debug level.
"""

from __future__ import annotations

import functools
import inspect
import logging
from collections.abc import Callable
from typing import Any, TypeVar

_T = TypeVar("_T")
_MAX_VALUE_LENGTH = 160
_TRACE_FRAME = "_traced_call"


def summarize(value: Any) -> str:
    """Render a value compactly for debug output.

    Args:
        value: Any object.

    Returns:
        Its representation, truncated to a readable length.
    """
    text = repr(value)
    if len(text) > _MAX_VALUE_LENGTH:
        return f"{text[: _MAX_VALUE_LENGTH - 3]}..."
    return text


def log_data(logger: logging.Logger, label: str, value: Any) -> None:
    """Log a key data structure on debug level, including its full content.

    Args:
        logger: Logger of the calling module.
        label: Short description of the data.
        value: Data to display; only rendered if debug logging is active.
    """
    if logger.isEnabledFor(logging.DEBUG):
        logger.debug("%s%s: %r", _indent(), label, value)


def _indent(own_frames: int = 0) -> str:
    """Indent by the number of traced calls on the current stack."""
    frame = inspect.currentframe()
    depth = 0
    while frame is not None:
        depth += frame.f_code.co_name == _TRACE_FRAME
        frame = frame.f_back
    return "  " * (depth - own_frames)


def _trace(func: Callable[..., _T], qualname: str) -> Callable[..., _T]:
    logger = logging.getLogger(func.__module__)
    signature = inspect.signature(func)

    @functools.wraps(func)
    def _traced_call(*args: Any, **kwargs: Any) -> _T:
        if not logger.isEnabledFor(logging.DEBUG):
            return func(*args, **kwargs)
        bound = signature.bind(*args, **kwargs)
        shown = ", ".join(
            f"{name}={summarize(value)}"
            for name, value in list(bound.arguments.items())[1:]
        )
        logger.debug("%s-> %s(%s)", _indent(1), qualname, shown)
        result = func(*args, **kwargs)
        if result is not None:
            logger.debug("%s<- %s: %s", _indent(1), qualname, summarize(result))
        return result

    return _traced_call


def traced(cls: type[_T]) -> type[_T]:
    """Log calls to all methods of a class on debug level.

    Each call is logged with its arguments, indented by call depth, followed by
    its return value. Dunder methods, properties, and static or class methods
    are left untouched.

    Args:
        cls: Class whose instance methods are wrapped.

    Returns:
        The same class with wrapped methods.
    """
    for name, member in list(vars(cls).items()):
        if inspect.isfunction(member) and not name.startswith("__"):
            setattr(cls, name, _trace(member, f"{cls.__name__}.{name}"))
    return cls
