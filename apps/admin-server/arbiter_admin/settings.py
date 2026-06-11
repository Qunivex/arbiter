from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings


class AdminSettings(BaseSettings):
    database_url: str = Field(
        default="postgresql+asyncpg://arbiter:arbiter@localhost:5432/arbiter"
    )
    redis_url: str | None = Field(default=None)
    log_level: str = Field(default="INFO")

    # Admin login (single operator account)
    admin_email: str = Field(default="admin@arbiter.local")
    admin_password: str = Field(default="changeme")

    # 32+ random bytes; rotates all sessions if changed
    session_secret: str = Field(default="dev-secret-change-in-prod-please-32chars!!")
    session_ttl_seconds: int = Field(default=86_400)

    # HMAC key used to derive lookup digests for API keys.
    # MUST match across all PDP and admin processes; rotating it invalidates every key.
    key_secret: str = Field(default="dev-key-secret-change-in-prod-please")

    # CORS — set to your UI origin in prod; "*" only for dev
    cors_origins: str = Field(default="http://localhost:5173")

    # Path to built UI static files; falls back to a placeholder page if missing
    ui_dir: str = Field(default="apps/admin-server/ui/dist")

    model_config = {"env_file": ".env", "extra": "ignore", "env_prefix": "ARBITER_"}


@lru_cache
def get_settings() -> AdminSettings:
    return AdminSettings()
