"""
app/main.py — FastAPI application factory.

Lifespan:
  • On startup  → init_db() creates tables (CREATE TABLE IF NOT EXISTS)
  • On shutdown → nothing extra needed; SQLAlchemy disposes connections

Routers:
  • /auth         — register, login
  • /observations — CRUD, all require auth
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import engine, init_db
from app.routers.auth import router as auth_router
from app.routers.observations import router as obs_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Run startup and shutdown logic."""
    await init_db()
    yield
    await engine.dispose()


app = FastAPI(
    title="Personal Memory Engine",
    description=(
        "Week 1 foundation: auth + provenance-tracked, field-level-encrypted "
        "observation storage. No ASR or LLM calls in this layer."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# ── CORS (permissive for local development) ───────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(auth_router)
app.include_router(obs_router)


@app.get("/health", tags=["meta"], summary="Health check")
async def health() -> dict[str, str]:
    return {"status": "ok"}
