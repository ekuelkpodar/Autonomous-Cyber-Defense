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


# Unique indexes on a tenant table that do not include the tenant, each with the reason it cannot make one tenant collide
# with a value of another. A new one fails the test below until it is scoped by tenant or named here with its reason.
UNSCOPED_UNIQUE = {
    "audit_log_seq_key": "the sequence number is drawn by the database, never sent by a caller",
    "ai_decisions_machine_signature": "led by the machine credential, which belongs to one tenant",
}


def test_every_unique_index_on_a_tenant_table_is_scoped_by_tenant(engines):
    """A unique index without the tenant would answer one tenant's write with a conflict on another tenant's value: that
    tells it the value exists there, and lets it block the other from using a value."""
    admin, _ = engines
    with admin.connect() as c:
        unscoped = rows(c, """
            SELECT i.relname AS index, t.relname AS on_table
            FROM pg_index ix JOIN pg_class t ON t.oid = ix.indrelid JOIN pg_class i ON i.oid = ix.indexrelid
            WHERE t.relnamespace = 'public'::regnamespace AND ix.indisunique AND NOT ix.indisprimary
              AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)
              AND NOT EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attname = 'tenant_id' AND a.attnum = ANY(ix.indkey))
            ORDER BY 1""")
        tenant_tables = rows(c, """SELECT count(DISTINCT attrelid) AS n FROM pg_attribute a JOIN pg_class t ON t.oid = a.attrelid
                                   WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r' AND a.attname = 'tenant_id'""")[0]["n"]
    assert tenant_tables >= 60                                   # the query looked at the tenant tables
    assert {r["index"] for r in unscoped} == set(UNSCOPED_UNIQUE), unscoped


# Tenant tables whose row-level security binds the application role but is not forced on the owner, by design: the narrow
# owner functions (sign-in, the worker's queue) must read them before a tenant is known (migration 0001).
NOT_FORCED = {"users", "outbox"}


def test_every_tenant_table_is_under_row_level_security_with_the_one_policy(engines):
    """Read from the catalog, so a new tenant table is covered the day its migration adds it: row-level security is on and
    forced, and the single policy lets a session see and write only rows of the tenant it is set to."""
    admin, _ = engines
    with admin.connect() as c:
        tables = rows(c, """SELECT t.relname AS name, t.relrowsecurity AS enabled, t.relforcerowsecurity AS forced
                            FROM pg_class t WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r'
                              AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)
                            ORDER BY 1""")
        policies = rows(c, "SELECT tablename, cmd, permissive, qual, with_check FROM pg_policies WHERE schemaname = 'public'")
        app = rows(c, "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'acip_app'")[0]
        owned = rows(c, "SELECT count(*) AS n FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'acip_app'")[0]["n"]
        may_truncate = rows(c, """SELECT count(*) AS n FROM pg_class t WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r'
                                  AND has_table_privilege('acip_app', t.oid, 'TRUNCATE')""")[0]["n"]
    assert len(tables) >= 70
    assert [t["name"] for t in tables if not t["enabled"]] == []
    assert {t["name"] for t in tables if not t["forced"]} == NOT_FORCED
    by_table: dict = {}
    for p in policies:
        by_table.setdefault(p["tablename"], []).append(p)
    rule = "(tenant_id = app_current_tenant())"
    for t in tables:
        got = by_table.get(t["name"], [])
        assert len(got) == 1, (t["name"], got)                      # one policy: a second permissive one would widen the first
        assert (got[0]["cmd"], got[0]["permissive"], got[0]["qual"], got[0]["with_check"]) == ("ALL", "PERMISSIVE", rule, rule), (t["name"], got[0])
    # The role the application connects as can neither step around the policy nor empty a table.
    assert (app["rolsuper"], app["rolbypassrls"], owned, may_truncate) == (False, False, 0, 0)


# Tables the application role may add rows to and can never change or delete from. A grant that widens one of them, or a
# new table meant to be append-only that is not, fails the test below; a new append-only table is added here with its migration.
APPEND_ONLY = {
    "audit_log", "alert_labels", "evidence_custody", "continuity_exercises",
    "code_scan_imports", "code_findings", "backup_records", "vendor_assessment_sources",
    "asset_baselines", "firewall_exports", "firewall_approvals",
    "device_compliance_imports", "device_compliance_records", "lab_assessments", "lab_assessment_findings",
    "file_classification_imports", "file_classifications",
    "encryption_requirements", "encryption_statements", "exercise_imports", "exercise_outcomes",
    "access_review_decisions", "provenance_attestations", "provenance_subjects",
    "ai_events", "ai_event_batches", "ai_decisions", "ai_fixture_effects", "ai_retrieval_checks", "ai_simulations", "ai_snapshots",
    "ai_delegation_revisions", "ai_destination_revisions", "ai_document_revisions", "ai_framework_link_reviews",
    "ai_cloud_imports", "ai_category_mappings", "ai_category_statements",
    "framework_versions", "framework_version_records", "framework_activations",
}
# The same, except that a row can be ended once: only these columns may be written after the row exists.
ENDED_ONCE = {"ai_cloud_links": {"withdrawn_at", "withdrawn_by"}, "machine_credentials": {"revoked_at", "revoked_by"},
              "provenance_signers": {"revoked_at", "revoked_by"}}


def test_the_application_role_cannot_change_or_delete_a_row_of_an_append_only_table(engines):
    admin, _ = engines
    with admin.connect() as c:
        got = rows(c, """SELECT t.relname AS name FROM pg_class t
                         WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r' AND has_table_privilege('acip_app', t.oid, 'INSERT')
                           AND NOT has_table_privilege('acip_app', t.oid, 'UPDATE') AND NOT has_table_privilege('acip_app', t.oid, 'DELETE')
                           AND NOT has_table_privilege('acip_app', t.oid, 'TRUNCATE')""")
        columns = rows(c, """SELECT t.relname AS name, a.attname AS col FROM pg_class t
                             JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum > 0 AND NOT a.attisdropped
                             WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r' AND has_table_privilege('acip_app', t.oid, 'INSERT')
                               AND NOT has_table_privilege('acip_app', t.oid, 'UPDATE')
                               AND has_column_privilege('acip_app', t.oid, a.attnum, 'UPDATE')""")
    may_write: dict = {}
    for r in columns:
        may_write.setdefault(r["name"], set()).add(r["col"])
    names = {r["name"] for r in got}
    assert names == APPEND_ONLY | set(ENDED_ONCE), sorted(names ^ (APPEND_ONLY | set(ENDED_ONCE)))
    assert may_write == ENDED_ONCE                                # no column of an append-only table may be written, and only these of the two


def test_every_tenant_table_is_in_the_list_a_demo_reset_goes_through(engines):
    """A tenant table missing from `TENANT_DATA_TABLES` would keep its rows when a demo tenant is reset. Read from the catalog,
    so the migration that adds a table fails here until the list names it. The reset keeps the tenant's users on purpose."""
    from packages.core.provision import TENANT_DATA_TABLES
    admin, _ = engines
    with admin.connect() as c:
        tables = {r["name"] for r in rows(c, """SELECT t.relname AS name FROM pg_class t
                                               WHERE t.relnamespace = 'public'::regnamespace AND t.relkind = 'r' AND EXISTS (
                                                 SELECT 1 FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)""")}
    assert tables - set(TENANT_DATA_TABLES) == {"users"} and set(TENANT_DATA_TABLES) <= tables
    assert len(TENANT_DATA_TABLES) == len(set(TENANT_DATA_TABLES))
