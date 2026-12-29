"""Application configuration loaded from environment variables."""
from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    APP_NAME: str = "AI Cloud Security Guardian"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    API_V1_PREFIX: str = "/api"

    # Security & JWT
    SECRET_KEY: str = "dev-only-insecure-secret-change-in-production-6f8a9c1b2d3e4f5a"
    FERNET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    COOKIE_SECURE: bool = False

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # Database (defaults to local SQLite for zero-setup local dev; Docker sets PostgreSQL)
    DATABASE_URL: str = "sqlite:///./guardian.db"

    # Redis & Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"
    CELERY_TASK_ALWAYS_EAGER: bool = True

    # Gemini API
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.0-flash"
    GEMINI_TIMEOUT_SECONDS: float = 20.0

    # AWS
    AWS_DEFAULT_REGION: str = "us-east-1"
    AWS_EXTERNAL_ID_PREFIX: str = "guardian-"
    ENABLE_LIVE_REMEDIATION: bool = False

    # Demo Mode
    DEMO_MODE_ENABLED: bool = True
    SEED_DEMO_DATA: bool = True

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 180
    AUTH_RATE_LIMIT_PER_MINUTE: int = 30

    # Reports Storage
    REPORTS_DIR: str = "./generated_reports"

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
