from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="ARBITER_",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://arbiter:arbiter@localhost:5432/arbiter"
    redis_url: str = "redis://localhost:6379"
    key_secret: str = "dev-key-secret-change-in-prod-please"
    log_level: str = "INFO"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
