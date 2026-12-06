"""Runtime settings. Production fails closed on development defaults."""
from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-jwt-secret-change-me-0000000000"  # noqa: S105 - placeholder, refused in production
DEV_EXPORT_KEY = "dev-only-export-key-change-me-00000000"
DEV_DB_PASSWORDS = ("acip_app_dev", "acip_owner_dev")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ACIP_", env_file=".env", extra="ignore")

    env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip"
    database_admin_url: str = "postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip"
    app_db_password: str = "acip_app_dev"  # noqa: S105 - dev placeholder, refused in production
    jwt_secret: str = DEV_JWT_SECRET
    export_signing_key: str = DEV_EXPORT_KEY
    dev_auth_enabled: bool = True
    inline_worker: bool = True
    artifacts_dir: str = "./var/artifacts"
    agent_provider: Literal["mock", "disabled"] = "mock"
    token_ttl_minutes: int = 480
    cors_origins: str = "http://localhost:5173"
    allow_live_feeds: bool = False
    max_request_bytes: int = 5_000_000
    rate_limit_per_minute: int = 600

    def production_problems(self) -> list[str]:
        """Reasons this configuration must not run in production. Empty list means acceptable."""
        problems = []
        if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
            problems.append("ACIP_JWT_SECRET is a development placeholder or shorter than 32 characters")
        if self.export_signing_key == DEV_EXPORT_KEY or len(self.export_signing_key) < 32:
            problems.append("ACIP_EXPORT_SIGNING_KEY is a development placeholder or too short")
        if self.dev_auth_enabled:
            problems.append("ACIP_DEV_AUTH_ENABLED must be false (development login is not allowed)")
        if any(p in self.database_url or p in self.database_admin_url for p in DEV_DB_PASSWORDS):
            problems.append("database URLs use development default credentials")
        return problems

    def assert_safe(self) -> None:
        if self.env == "production":
            problems = self.production_problems()
            if problems:
                raise RuntimeError("Refusing to start in production: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()
