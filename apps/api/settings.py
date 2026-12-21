"""Runtime settings. Production fails closed on development defaults."""
from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-jwt-secret-change-me-0000000000"  # noqa: S105 - placeholder, refused in production
DEV_EXPORT_KEY = "dev-only-export-key-change-me-00000000"
DEV_ANCHOR_KEY = "dev-only-anchor-key-change-me-00000000"
DEV_DB_PASSWORDS = ("acip_app_dev", "acip_owner_dev")
DEV_NEO4J_PASSWORD = "acip_neo4j_dev"  # noqa: S105 - placeholder, refused in production


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ACIP_", env_file=".env", extra="ignore")

    env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip"
    database_admin_url: str = "postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip"
    app_db_password: str = "acip_app_dev"  # noqa: S105 - dev placeholder, refused in production
    # Graph projection store (rebuildable; PostgreSQL stays the source of truth).
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = DEV_NEO4J_PASSWORD
    # Sessions used for the additions of a large graph write (D-12). 1 writes in one session, in one order.
    graph_write_sessions: int = Field(4, ge=1, le=8)
    jwt_secret: str = DEV_JWT_SECRET
    export_signing_key: str = DEV_EXPORT_KEY
    dev_auth_enabled: bool = True
    inline_worker: bool = True
    artifacts_dir: str = "./var/artifacts"
    # "daily": the worker applies each tenant's retention periods once a day. "off": only
    # scripts/retention.py --apply deletes anything.
    retention_schedule: Literal["off", "daily"] = "off"
    # Audit anchors. Empty directory = off: no anchor is written. Otherwise the worker appends each
    # tenant's latest audit chain hash to a file there every interval. Point it at storage the
    # database host cannot rewrite; see packages/core/anchors.py for what an anchor does not prove.
    audit_anchor_dir: str = ""
    audit_anchor_key: str = DEV_ANCHOR_KEY
    audit_anchor_interval_minutes: int = 60
    agent_provider: Literal["mock", "disabled"] = "mock"
    # AI governance. OBSERVE: record imported AI events only. SHADOW: also evaluate proposed actions and record what
    # would happen. LOCAL_ENFORCE: an allowed proposal runs the in-process demo tool (a row in this database).
    # Any other value stops the application at startup. No mode reaches anything outside the application.
    ai_gateway_mode: Literal["OBSERVE", "SHADOW", "LOCAL_ENFORCE"] = "OBSERVE"
    # Integration contracts: off by default. On, a local document can be validated against a contract and a plan
    # exported as an inert document. Nothing connects to another system in either state.
    integrations_enabled: bool = False
    token_ttl_minutes: int = 480
    cors_origins: str = "http://localhost:5173"
    allow_live_feeds: bool = False
    max_request_bytes: int = 5_000_000
    rate_limit_per_minute: int = 600
    # OpenTelemetry. Empty endpoint = off: nothing is collected or sent. Otherwise the base URL of an
    # OTLP/HTTP receiver (for example http://localhost:4318).
    otel_endpoint: str = ""
    otel_metric_interval_seconds: int = 30

    def production_problems(self) -> list[str]:
        """Reasons this configuration must not run in production. Empty list means acceptable."""
        problems = []
        if self.jwt_secret == DEV_JWT_SECRET or len(self.jwt_secret) < 32:
            problems.append("ACIP_JWT_SECRET is a development placeholder or shorter than 32 characters")
        if self.export_signing_key == DEV_EXPORT_KEY or len(self.export_signing_key) < 32:
            problems.append("ACIP_EXPORT_SIGNING_KEY is a development placeholder or too short")
        if self.audit_anchor_dir and (self.audit_anchor_key == DEV_ANCHOR_KEY or len(self.audit_anchor_key) < 32):
            problems.append("ACIP_AUDIT_ANCHOR_KEY is a development placeholder or too short while anchoring is on")
        if self.audit_anchor_dir and self.audit_anchor_key == self.export_signing_key:
            problems.append("ACIP_AUDIT_ANCHOR_KEY must differ from ACIP_EXPORT_SIGNING_KEY")
        if self.dev_auth_enabled:
            problems.append("ACIP_DEV_AUTH_ENABLED must be false (development login is not allowed)")
        if any(p in self.database_url or p in self.database_admin_url for p in DEV_DB_PASSWORDS):
            problems.append("database URLs use development default credentials")
        if self.neo4j_password == DEV_NEO4J_PASSWORD:
            problems.append("ACIP_NEO4J_PASSWORD is the development placeholder")
        if self.ai_gateway_mode == "LOCAL_ENFORCE":
            problems.append("ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE drives a demo tool and is not a production control")
        if not self.neo4j_uri.startswith(("bolt+s://", "neo4j+s://")):
            problems.append("ACIP_NEO4J_URI must use an encrypted scheme (bolt+s:// or neo4j+s://)")
        return problems

    def assert_safe(self) -> None:
        if self.env == "production":
            problems = self.production_problems()
            if problems:
                raise RuntimeError("Refusing to start in production: " + "; ".join(problems))


@lru_cache
def get_settings() -> Settings:
    return Settings()
