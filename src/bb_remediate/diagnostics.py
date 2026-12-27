"""Debug tracing and dry-run helpers shared across the workflow.

Tracing logs the function call chain on debug level. The dry-run switch turns
persistent or publishing operations into debug messages so that workflows can
be exercised manually without side effects.
"""

from __future__ import annotations

import functools
import inspect
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

_T = TypeVar("_T")
_MAX_VALUE_LENGTH = 160
_TRACE_FRAME = "_traced_call"

if TYPE_CHECKING:
    from bb_remediate.workflow_config import WorkflowConfig


def _is_dry_run(config: WorkflowConfig | None) -> bool:
    return config is not None and config.dry_run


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


def skip_in_dry_run(
    result: Any = True,
) -> Callable[[Callable[..., _T]], Callable[..., _T]]:
    """Replace a writing method by debug output when its instance is in dry-run.

    The decorated method's instance must expose an optional workflow ``config``.

    Args:
        result: Value returned instead of executing the method.

    Returns:
        A decorator for instance methods.
    """

    def decorator(func: Callable[..., _T]) -> Callable[..., _T]:
        logger = logging.getLogger(func.__module__)

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> _T:
            if not _is_dry_run(args[0].config):
                return func(*args, **kwargs)
            shown = ", ".join(
                [summarize(arg) for arg in args[1:]]
                + [f"{key}={summarize(value)}" for key, value in kwargs.items()]
            )
            logger.debug(
                "%sDRY-RUN: skipped %s(%s)", _indent(), func.__qualname__, shown
            )
            return result

        return wrapper

    return decorator


def write_file(
    path: Path,
    contents: str,
    config: WorkflowConfig | None = None,
    *,
    atomic: bool = False,
) -> bool:
    """Write a text file, or log its content instead in dry-run mode.

    Args:
        path: Destination file; missing parent directories are created.
        contents: UTF-8 text to write.
        config: Workflow settings; a dry run logs the content instead.
        atomic: Write through a temporary sibling and replace the destination.

    Returns:
        ``True`` if the file was written, ``False`` if skipped by dry-run.

    Raises:
        OSError: If the file cannot be written.
    """
    if _is_dry_run(config):
        logging.getLogger(__name__).debug(
            "%sDRY-RUN: skipped writing %s:\n%s", _indent(), path, contents
        )
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    if not atomic:
        path.write_text(contents, encoding="utf-8")
        return True
    temporary_path = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    temporary_path.write_text(contents, encoding="utf-8")
    temporary_path.replace(path)
    return True
