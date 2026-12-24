"""Async SQLAlchemy engine, session factory and declarative base."""

from __future__ import annotations

import ssl
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import Settings, get_settings


class Base(DeclarativeBase):
    """Declarative base for every ORM model."""


_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def connect_arguments(settings: Settings) -> dict[str, Any]:
    """Driver options shared by the application and the migrations."""
    arguments: dict[str, Any] = {"server_settings": {"application_name": "xenoproxy"}}
    if settings.db_ssl_ca_file:
        context = ssl.create_default_context(cafile=settings.db_ssl_ca_file)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        arguments["ssl"] = context
    return arguments


def get_engine() -> AsyncEngine:
    global _engine
    if _engine is None:
        settings = get_settings()
        _engine = create_async_engine(
            settings.database_url,
            pool_size=10,
            max_overflow=5,
            pool_pre_ping=True,
            pool_recycle=1800,
            echo=False,
            connect_args=connect_arguments(settings),
        )
    return _engine


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    global _session_factory
    if _session_factory is None:
        _session_factory = async_sessionmaker(get_engine(), expire_on_commit=False, autoflush=False)
    return _session_factory


async def session_scope() -> AsyncIterator[AsyncSession]:
    """Yield a session that commits on success and rolls back on failure."""
    factory = get_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def dispose_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
