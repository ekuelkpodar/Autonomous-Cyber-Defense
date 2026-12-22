"""Test harness. Uses a dedicated database (acip_test) migrated from blank at session start.
Every test gets brand-new tenants, so tests are independent and never touch demo data."""
import json
import os
import tempfile
import uuid
from pathlib import Path

ADMIN_URL = os.environ.get("ACIP_TEST_DATABASE_ADMIN_URL",
                           "postgresql+psycopg://acip_owner:acip_owner_dev@localhost:5432/acip_test")
APP_URL = os.environ.get("ACIP_TEST_DATABASE_URL",
                         "postgresql+psycopg://acip_app:acip_app_dev@localhost:5432/acip_test")
os.environ.update({
    "ACIP_ENV": "test", "ACIP_DATABASE_URL": APP_URL, "ACIP_DATABASE_ADMIN_URL": ADMIN_URL,
    "ACIP_INLINE_WORKER": "false", "ACIP_ARTIFACTS_DIR": tempfile.mkdtemp(prefix="acip-test-artifacts-"),
    "ACIP_RATE_LIMIT_PER_MINUTE": "100000",
    "ACIP_NEO4J_URI": os.environ.get("ACIP_TEST_NEO4J_URI", "bolt://localhost:7687"), "ACIP_AGENT_PROVIDER": "mock", "ACIP_ALLOW_LIVE_FEEDS": "false",
})

import pytest  # noqa: E402
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from apps.api.main import app  # noqa: E402
from packages.connectors.feeds import SyntheticAdvisoryConnector, sync_feed  # noqa: E402
from packages.core.db import get_engine, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user  # noqa: E402
from workers.outbox import drain  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
CREATED_TENANTS: list[str] = []
ROLES = ["analyst", "approver", "tenant_admin", "auditor", "viewer"]


@pytest.fixture(scope="session", autouse=True)
def migrated_db():
    """T01 (database part): migrations apply from a blank database, downgrade, and re-apply."""
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.cmd_opts = type("o", (), {"x": [f"url={ADMIN_URL}"]})()
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    yield
    # The PostgreSQL test database is rebuilt every session; remove this session's tenants from the
    # shared Neo4j instance too, so test graphs do not accumulate next to development data.
    from packages.graph.projection import clear_tenant
    for tid in CREATED_TENANTS:
        clear_tenant(tid)


@pytest.fixture(scope="session")
def engines(migrated_db):
    return get_engine(ADMIN_URL), get_engine(APP_URL)


@pytest.fixture(scope="session")
def client(migrated_db):
    with TestClient(app) as c:
        yield c


class Tenant:
    def __init__(self, client, engines, label):
        self.client, (self.admin, self.app) = client, engines
        self.slug = f"t-{label}-{uuid.uuid4().hex[:8]}"
        self.id = ensure_tenant(self.admin, self.slug, f"Test tenant {label}", is_demo=True)
        CREATED_TENANTS.append(self.id)
        self.users = {r: ensure_user(self.admin, self.id, f"{r}@{self.slug}.example", r, r) for r in ROLES}
        self._tokens: dict[str, str] = {}

    def h(self, role: str = "analyst") -> dict[str, str]:
        if role not in self._tokens:
            r = self.client.post("/api/v1/auth/dev-login", json={"tenant": self.slug, "email": f"{role}@{self.slug}.example"})
            assert r.status_code == 200, r.text
            self._tokens[role] = r.json()["token"]
        return {"Authorization": f"Bearer {self._tokens[role]}"}

    def conn(self):
        return tenant_conn(self.app, self.id)

    def drain(self) -> int:
        return drain(self.app)

    def get(self, path, role="analyst", **kw):
        return self.client.get(f"/api/v1{path}", headers=self.h(role), **kw)

    def post(self, path, body=None, role="analyst", **kw):
        return self.client.post(f"/api/v1{path}", headers=self.h(role), json=body, **kw)

    def put(self, path, body=None, role="analyst"):
        return self.client.put(f"/api/v1{path}", headers=self.h(role), json=body)

    def patch(self, path, body=None, role="analyst"):
        return self.client.patch(f"/api/v1{path}", headers=self.h(role), json=body)

    def seed(self, events: bool = True) -> None:
        """Synthetic demo inventory (+ events), processed through the worker."""
        with self.conn() as c:
            sync_feed(c, self.id, SyntheticAdvisoryConnector())
        inv = json.loads((ROOT / "fixtures/synthetic/demo_a_inventory.json").read_text())
        r = self.post("/imports/assets", inv)
        assert r.status_code == 201, r.text
        if events:
            ev = json.loads((ROOT / "fixtures/synthetic/demo_a_events.json").read_text())["events"]
            for e in ev:
                e["tenant_id"] = self.slug
            r = self.post("/imports/events", {"events": ev})
            assert r.status_code == 201, r.text
        self.drain()

    def asset_id(self, external_id: str) -> str:
        items = self.get("/assets", params={"q": external_id}).json()["items"]
        return next(a["id"] for a in items if a["external_id"] == external_id)


@pytest.fixture
def tenant_a(client, engines):
    return Tenant(client, engines, "a")


@pytest.fixture
def tenant_b(client, engines):
    return Tenant(client, engines, "b")


def make_event(n: int, asset: str = "demo-workstation-01", outcome: str = "failure", minute: int = 0,
               second: int = 0, **over):
    e = {"schema_version": "1.0", "event_id": f"evt-{n}", "source": "test-fixture",
         "observed_at": f"2026-11-10T09:{minute:02d}:{second:02d}Z", "event_class": "authentication",
         "outcome": outcome, "asset_external_id": asset, "severity": "low",
         "evidence_ref": f"fixture://test/{n}", "classification": "synthetic", "attributes": {}}
    e.update(over)
    return e
