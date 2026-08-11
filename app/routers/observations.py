"""
app/routers/observations.py — CRUD endpoints for user observations.

All endpoints:
  • Require a valid JWT (via get_current_user dependency)
  • Are strictly scoped to the authenticated user's own observations
  • Decrypt content before returning — ciphertext never appears in responses

Immutability contract:
  raw_content_encrypted is set once at INSERT and there is no UPDATE
  path anywhere in this file (or anywhere else in this layer).

DELETE behaviour:
  Hard delete (DELETE FROM) with no soft-delete flag. This is the first
  link of a deletion cascade that wider system components will hook into
  in later weeks. The DB FK already carries ON DELETE CASCADE for child
  rows in future tables.
"""

from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import get_current_user
from app.config import get_settings
from app.crypto import decrypt, encrypt, unwrap_key
from app.database import get_db
from app.models import Observation, User
from app.schemas import ObservationCreate, ObservationOut

router = APIRouter(prefix="/observations", tags=["observations"])
settings = get_settings()


# ── Internal helper ───────────────────────────────────────────────────────────


def _to_out(obs: Observation, data_key: bytes) -> ObservationOut:
    """
    Decrypt an Observation row into an ObservationOut schema.

    *data_key* must be the caller's local variable — never a cached value.
    """
    raw_content = decrypt(obs.raw_content_encrypted, data_key)
    normalized_content = (
        decrypt(obs.normalized_content_encrypted, data_key)
        if obs.normalized_content_encrypted is not None
        else None
    )
    return ObservationOut(
        id=obs.id,
        user_id=obs.user_id,
        captured_at=obs.captured_at,
        source_type=obs.source_type,
        source_reference=obs.source_reference,
        raw_content=raw_content,
        normalized_content=normalized_content,
        confidence=obs.confidence,
        processing_status=obs.processing_status,
        created_at=obs.created_at,
        updated_at=obs.updated_at,
    )


def _get_data_key(user: User) -> bytes:
    """
    Unwrap the user's data key into a local bytes variable.

    IMPORTANT: Assign the return value to a local variable in the calling
    function. Do NOT store it on a shared object, module-level name, or
    any structure that survives the request.
    """
    return unwrap_key(user.encryption_key_encrypted, settings.master_encryption_key)


# ── Endpoints ─────────────────────────────────────────────────────────────────


@router.post(
    "",
    response_model=ObservationOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new observation",
)
async def create_observation(
    body: ObservationCreate,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ObservationOut:
    # Unwrap the data key — local variable, dies with this function call.
    data_key: bytes = _get_data_key(current_user)

    captured_at = body.captured_at or datetime.now(timezone.utc)

    obs = Observation(
        user_id=current_user.id,
        captured_at=captured_at,
        source_type=body.source_type,
        source_reference=body.source_reference,
        raw_content_encrypted=encrypt(body.raw_content, data_key),
        # normalized_content stays null — filled in by Week 2+ extractor.
        normalized_content_encrypted=None,
        confidence=body.confidence,
        processing_status="captured",
    )
    db.add(obs)
    await db.flush()  # populate obs.id, obs.created_at, obs.updated_at

    result = _to_out(obs, data_key)
    # data_key goes out of scope here — not reachable by any other request.
    return result


@router.get(
    "",
    response_model=list[ObservationOut],
    summary="List all observations for the current user (most recent first)",
)
async def list_observations(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> list[ObservationOut]:
    data_key: bytes = _get_data_key(current_user)

    stmt = (
        select(Observation)
        .where(Observation.user_id == current_user.id)
        .order_by(Observation.captured_at.desc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [_to_out(obs, data_key) for obs in rows]


@router.get(
    "/{observation_id}",
    response_model=ObservationOut,
    summary="Fetch a single observation by ID",
)
async def get_observation(
    observation_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> ObservationOut:
    data_key: bytes = _get_data_key(current_user)

    stmt = select(Observation).where(
        Observation.id == observation_id,
        Observation.user_id == current_user.id,  # ownership check
    )
    obs = (await db.execute(stmt)).scalar_one_or_none()
    if obs is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")

    return _to_out(obs, data_key)


@router.delete(
    "/{observation_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Hard-delete an observation (no soft-delete flag)",
)
async def delete_observation(
    observation_id: UUID,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> None:
    # Confirm existence + ownership before issuing DELETE.
    stmt_check = select(Observation.id).where(
        Observation.id == observation_id,
        Observation.user_id == current_user.id,
    )
    existing = (await db.execute(stmt_check)).scalar_one_or_none()
    if existing is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")

    await db.execute(
        delete(Observation).where(
            Observation.id == observation_id,
            Observation.user_id == current_user.id,  # belt-and-suspenders
        )
    )
    # 204 No Content — return None, FastAPI handles the empty body.
