"""
app/routers/auth.py — Registration and login endpoints.

POST /auth/register
  • Validates email uniqueness
  • Hashes the password with bcrypt
  • Generates a fresh per-user data key, wraps it with the master key,
    stores only the wrapped form — raw key never persists
  • Returns a JWT so the client is immediately authenticated

POST /auth/token  (OAuth2 password flow)
  • Verifies email + password
  • Returns a JWT
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import create_access_token, hash_password, verify_password
from app.config import get_settings
from app.crypto import generate_data_key, wrap_key
from app.database import get_db
from app.models import User
from app.schemas import Token, UserCreate

router = APIRouter(prefix="/auth", tags=["auth"])
settings = get_settings()


@router.post(
    "/register",
    response_model=Token,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
async def register(
    body: UserCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Token:
    # ── Check for existing account ────────────────────────────────────────────
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with that email already exists.",
        )

    # ── Envelope-encrypt the per-user data key ────────────────────────────────
    # raw_data_key lives only in this local variable; it is NEVER stored.
    raw_data_key: bytes = generate_data_key()
    wrapped_key: str = wrap_key(raw_data_key, settings.master_encryption_key)
    # Immediately overwrite the local reference — belt-and-suspenders.
    del raw_data_key

    # ── Persist the new user ──────────────────────────────────────────────────
    user = User(
        email=body.email,
        hashed_password=hash_password(body.password),
        encryption_key_encrypted=wrapped_key,
    )
    db.add(user)
    await db.flush()  # get the auto-generated UUID before commit

    token = create_access_token(user.id)
    return Token(access_token=token)


@router.post(
    "/token",
    response_model=Token,
    summary="Login and obtain a JWT (OAuth2 password flow)",
)
async def login(
    form: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> Token:
    result = await db.execute(select(User).where(User.email == form.username))
    user = result.scalar_one_or_none()

    if user is None or not verify_password(form.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return Token(access_token=create_access_token(user.id))
