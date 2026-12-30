"""The operator's read-only check for rows of one tenant that reference a row of another through a foreign key."""
import pytest

from packages.core.db import execute, rows, scalar
from scripts.check_tenant_references import CheckError, check
from tests.conftest import ADMIN_URL
from tests.test_risk_graph import _backup_url

pytestmark = pytest.mark.security


def _reads_all(url: str) -> bool:
    from sqlalchemy import create_engine, text
    with create_engine(url).connect() as c:
        return bool(c.execute(text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")).scalar())


def test_the_check_finds_a_row_that_names_another_tenants_row_and_changes_nothing(tenant_a, tenant_b):
    if not _reads_all(ADMIN_URL):
        # A role under row-level security would see nothing and report nothing: refused, never a pass.
        with pytest.raises(CheckError, match="BYPASSRLS"):
            check(ADMIN_URL)
    url = _backup_url()
    if url is None:
        pytest.skip("no role that reads every tenant is available")
    tenant_a.seed()
    tenant_b.seed()
    mine = {tenant_a.id, tenant_b.id}
    named = lambda out: [f for f in out["findings"] if any(mine & set(p.values()) for p in f["tenant_pairs"])]      # noqa: E731
    clean = check(url)
    assert clean["foreign_keys_checked"] >= 60 and named(clean) == [] and "only reads" in clean["changed"]
    # Through the API no such row can be made (tests/test_reference_sweep.py). One is written here directly, the way the
    # fixed defect would have left it: tenant B's own row, accepted by the foreign key, naming an incident of tenant A.
    alert = tenant_a.get("/alerts?limit=1").json()["items"][0]["id"]
    incident = tenant_a.post("/incidents", {"title": "Synthetic: reference check", "severity": "low", "alert_ids": [alert]}).json()["id"]
    with tenant_b.conn() as c:
        execute(c, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description)
                      VALUES (:t, CAST(:i AS uuid), now(), 'case', 'synthetic row for the reference check')""", t=tenant_b.id, i=incident)
        counts = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("incident_timeline", "audit_log")}  # noqa: S608
    found = named(check(url))
    assert found == [{"table": "incident_timeline", "column": "incident_id", "references": "incidents.id", "rows": 1,
                      "tenant_pairs": [{"row_tenant": tenant_b.id, "referenced_tenant": tenant_a.id}]}]
    # Neither tenant sees the other's part of it, and the check wrote nothing.
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM incident_timeline WHERE description = 'synthetic row for the reference check'") == []
    with tenant_b.conn() as c:
        assert {t: scalar(c, f"SELECT count(*) FROM {t}") for t in counts} == counts  # noqa: S608
        execute(c, "DELETE FROM incident_timeline WHERE description = 'synthetic row for the reference check'")
    assert named(check(url)) == []
