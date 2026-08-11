"""
app/config.py — Environment-driven configuration via Pydantic Settings.

All secrets are read from environment variables (or a .env file).
Nothing here is hard-coded; the app refuses to start if required vars
are missing.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
    )

    # ── Database ──────────────────────────────────────────────────────────────
    database_url: str  # e.g. postgresql+asyncpg://user:pass@host:5432/dbname

    # ── Encryption ────────────────────────────────────────────────────────────
    # 32 random bytes encoded as 64 hex characters.
    # Used *only* to wrap/unwrap per-user data keys; never touches DB content.
    # Generate:  python -c "import secrets; print(secrets.token_hex(32))"
    master_encryption_key: str

    # ── JWT ───────────────────────────────────────────────────────────────────
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    jwt_expire_days: int = 7


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached singleton Settings instance."""
    return Settings()
