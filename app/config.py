"""Application configuration loaded from environment variables."""

from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass

logger = logging.getLogger(__name__)

_EPHEMERAL_SECRET_KEY: str | None = None


def _resolve_secret_key() -> str:
    """Return SECRET_KEY from env or generate a process-local random key with a warning."""
    global _EPHEMERAL_SECRET_KEY
    configured = os.getenv("SECRET_KEY", "").strip()
    if configured:
        return configured
    if _EPHEMERAL_SECRET_KEY is None:
        _EPHEMERAL_SECRET_KEY = secrets.token_hex(32)
        logger.warning(
            "SECRET_KEY environment variable is not set; generated a random key at startup, "
            "so user sessions will reset when the server restarts."
        )
    return _EPHEMERAL_SECRET_KEY


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings for Unhook."""

    app_name: str = "Unhook: Spot the Hook"
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    database_path: str = "fraud_shield.db"
    secret_key: str = ""
    gemini_timeout_seconds: float = 12.0
    max_message_length: int = 4000


def get_settings() -> Settings:
    """Read fresh settings from environment variables."""
    return Settings(
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
        database_path=os.getenv("DATABASE_PATH", "fraud_shield.db").strip() or "fraud_shield.db",
        secret_key=_resolve_secret_key(),
        gemini_timeout_seconds=float(os.getenv("GEMINI_TIMEOUT_SECONDS", "12.0")),
        max_message_length=int(os.getenv("MAX_MESSAGE_LENGTH", "4000")),
    )
