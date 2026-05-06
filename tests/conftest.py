"""
Shared pytest fixtures for integration tests.
Requires postgres + redis running (see deploy/docker-compose.test.yml).
"""
from __future__ import annotations

import os

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://arbiter_test:arbiter_test@localhost:5433/arbiter_test",
)
TEST_REDIS_URL = os.environ.get("TEST_REDIS_URL", "redis://localhost:6380")


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


@pytest_asyncio.fixture(scope="session")
async def db_engine() -> object:  # type: ignore[misc]
    engine = create_async_engine(TEST_DATABASE_URL, echo=False)

    # Run migrations
    from alembic import command
    from alembic.config import Config

    alembic_cfg = Config("alembic.ini")
    alembic_cfg.set_main_option("sqlalchemy.url", TEST_DATABASE_URL)
    import asyncio
    from functools import partial
    await asyncio.get_event_loop().run_in_executor(
        None, partial(command.upgrade, alembic_cfg, "head")
    )

    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def session_factory(db_engine: object) -> async_sessionmaker:  # type: ignore[type-arg]
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, AsyncEngine
    return async_sessionmaker(db_engine, expire_on_commit=False, class_=AsyncSession)  # type: ignore[arg-type]


@pytest_asyncio.fixture
async def pdp_client(session_factory: async_sessionmaker, tmp_path: object) -> AsyncClient:  # type: ignore[type-arg]
    """Returns an AsyncClient wired to a real PDP app using the test database."""
    import os
    os.environ["DATABASE_URL"] = TEST_DATABASE_URL
    os.environ["REDIS_URL"] = TEST_REDIS_URL

    # Reload settings so the app picks up test env
    import arbiter_pdp.settings as _s
    _s._settings = None

    from arbiter_pdp.main import create_app
    app = create_app()

    async with AsyncClient(
        transport=ASGITransport(app=app),  # type: ignore[arg-type]
        base_url="http://test",
    ) as client:
        yield client
