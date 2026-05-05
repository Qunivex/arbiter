from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+asyncpg://arbiter:arbiter@localhost:5432/arbiter"
    redis_url: str = "redis://localhost:6379"  # set to "" to disable Redis
    secret_key: str = "dev-secret-key-change-in-prod"
    log_level: str = "INFO"
    log_format: str = "json"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings
