"""Small helpers shared by the test modules."""

from __future__ import annotations

from typing import TypeVar

T = TypeVar("T")


def must(value: T | None) -> T:
    """Narrow ``Optional[T]`` to ``T``, failing the test if it is ``None``."""
    if value is None:
        raise AssertionError("unexpected None")
    return value
