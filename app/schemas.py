"""
app/schemas.py — Pydantic request/response models.

All "Out" schemas carry *decrypted* plaintext; no ciphertext ever
appears in an API response.
"""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


# ── Auth ──────────────────────────────────────────────────────────────────────


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: UUID
    email: EmailStr
    created_at: datetime

    model_config = {"from_attributes": True}


# ── Observations ──────────────────────────────────────────────────────────────


class ObservationCreate(BaseModel):
    raw_content: str = Field(min_length=1)
    source_type: str = Field(default="manual", max_length=64)
    source_reference: str | None = Field(default=None)
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    # Optionally allow the client to back-date a captured_at timestamp
    # (e.g. voice recordings captured earlier).  Defaults to server time.
    captured_at: datetime | None = Field(default=None)


class ObservationOut(BaseModel):
    id: UUID
    user_id: UUID
    captured_at: datetime
    source_type: str
    source_reference: str | None
    # Decrypted plaintext on the way out — ciphertext NEVER in responses.
    raw_content: str
    normalized_content: str | None
    confidence: float | None
    processing_status: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}
