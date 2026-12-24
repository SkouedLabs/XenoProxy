"""Reading JSON that came from outside, where any field may have an unexpected type."""

from __future__ import annotations

from typing import Any


def as_dict(value: object) -> dict[str, Any]:
    """The value when it is a JSON object, an empty one otherwise."""
    return value if isinstance(value, dict) else {}
