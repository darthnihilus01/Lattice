"""
app/database.py — Async SQLAlchemy engine, session factory, and table init.

Tables are auto-created on startup via CREATE TABLE IF NOT EXISTS, which
is fine for a single-developer Week-1 build. Migrations tooling is
explicitly out of scope this week.
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import get_settings

settings = get_settings()

engine = create_async_engine(
    settings.database_url,
    echo=False,          # set True temporarily to log SQL during debugging
    pool_pre_ping=True,  # evict stale connections
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


async def init_db() -> None:
    """Create all tables if they don't exist yet. Called at app startup."""
    # Import here to ensure all models are registered on the metadata before
    # we call create_all.
    from app.models import Base  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency: yields an async session per request."""
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
