"""
FastAPI dependency providers for database sessions and Redis.
"""
from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from arbiter_pdp.settings import get_settings

_engine = create_async_engine(get_settings().database_url, pool_pre_ping=True)
_async_session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
    _engine, expire_on_commit=False
)


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    return _async_session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with _async_session_factory() as session:
        yield session


DbSession = Annotated[AsyncSession, Depends(get_db)]
