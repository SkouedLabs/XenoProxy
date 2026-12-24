"""Shared request and response models."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator


class StrictModel(BaseModel):
    """Base model refusing unknown fields, which blocks mass assignment."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @model_validator(mode="before")
    @classmethod
    def _refuse_nul(cls, data: Any) -> Any:
        """PostgreSQL stores no NUL. A loop, not recursion: the depth is the caller's."""
        pending = [data]
        while pending:
            item = pending.pop()
            if isinstance(item, str):
                if "\x00" in item:
                    raise ValueError("NUL characters are not accepted")
            elif isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list | tuple | set):
                pending.extend(item)
        return data


class Page[T](BaseModel):
    """One page of a server-side paginated list."""

    items: list[T]
    total: int
    page: int
    page_size: int


class MessageResponse(BaseModel):
    message: str
    details: dict[str, Any] = Field(default_factory=dict)
