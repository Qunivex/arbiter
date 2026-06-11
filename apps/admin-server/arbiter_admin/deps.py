"""FastAPI dependencies for the admin server."""
from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Annotated

from fastapi import Cookie, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from arbiter_admin.settings import get_settings

_settings = get_settings()
_engine = create_async_engine(_settings.database_url, pool_pre_ping=True)
_async_session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
    _engine, expire_on_commit=False
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with _async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


DbSession = Annotated[AsyncSession, Depends(get_db)]


async def require_admin(
    request: Request,
    session_cookie: str | None = Cookie(default=None, alias="arbiter_admin_session"),
) -> str:
    if session_cookie is None:
        raise HTTPException(status_code=401, detail="authentication required")
    store = request.app.state.session_store
    token = store.verify_cookie_value(session_cookie)
    if token is None:
        raise HTTPException(status_code=401, detail="invalid session")
    data = await store.get_session(token)
    if data is None:
        raise HTTPException(status_code=401, detail="session expired")
    return data["email"]


AdminUser = Annotated[str, Depends(require_admin)]
