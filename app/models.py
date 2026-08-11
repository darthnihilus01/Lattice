"""
app/models.py — SQLAlchemy ORM table definitions.

Two tables:
  • users        — identity + wrapped per-user encryption key
  • observations — provenance-tracked, field-level-encrypted content

raw_content_encrypted is intentionally never updated after INSERT;
there is no UPDATE path for it anywhere in the codebase.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    email: Mapped[str] = mapped_column(
        String(320),
        unique=True,
        nullable=False,
        index=True,
    )
    hashed_password: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        server_default=func.now(),
        nullable=False,
    )

    # JSONB column for future writing-style profile; null until the
    # extraction step (Week 2+) populates it.
    writing_style_profile: Mapped[dict | None] = mapped_column(
        JSONB, nullable=True, default=None
    )

    # Wrapped (AES-256-GCM encrypted) per-user data key.
    # Format: "<nonce_b64>:<ciphertext_b64>" — see app/crypto.py.
    # The plaintext data key NEVER appears in the database.
    encryption_key_encrypted: Mapped[str] = mapped_column(Text, nullable=False)

    # Relationship for cascading deletes at the ORM level (used when the
    # full deletion cascade is wired up in later weeks).
    observations: Mapped[list["Observation"]] = relationship(
        "Observation",
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email!r}>"


class Observation(Base):
    __tablename__ = "observations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    # When the observation was *captured* (client-supplied or server time).
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        nullable=False,
    )

    # Provenance metadata — what created this observation.
    source_type: Mapped[str] = mapped_column(
        String(64), nullable=False
    )  # e.g. "manual", "voice"
    source_reference: Mapped[str | None] = mapped_column(
        Text, nullable=True, default=None
    )  # e.g. recording filename, URL, etc.

    # ── Encrypted content fields ──────────────────────────────────────────────
    # Format for both: "<nonce_b64>:<ciphertext_b64>" (see app/crypto.py).
    # raw_content_encrypted: IMMUTABLE after first write.
    raw_content_encrypted: Mapped[str] = mapped_column(Text, nullable=False)

    # Filled in by a future extraction worker (Week 2+); null for now.
    normalized_content_encrypted: Mapped[str | None] = mapped_column(
        Text, nullable=True, default=None
    )

    # ── Processing metadata ───────────────────────────────────────────────────
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True, default=None)
    processing_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="captured"
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        server_default=func.now(),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
        nullable=False,
    )

    user: Mapped["User"] = relationship("User", back_populates="observations")

    def __repr__(self) -> str:
        return (
            f"<Observation id={self.id} user_id={self.user_id} "
            f"status={self.processing_status!r}>"
        )
