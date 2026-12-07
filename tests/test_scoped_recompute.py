"""Finding matching and risk recomputation follow the size of the change, not of the tenant."""
import uuid

from packages.connectors.feeds import get_connector, sync_feed
from packages.connectors.ingest import match_findings
from packages.core.db import execute, rows, scalar
from packages.core.outbox import MAX_SCOPED_ASSETS, enqueue_for_assets
from packages.risk.service import recompute

INV = {"assets": [{"external_id": f"s{i}", "name": f"s{i}", "asset_type": "server", "criticality": 3} for i in range(3)],
       "components": [{"asset": f"s{i}", "name": "httpd", "vendor": "apache", "product": "http_server", "version": "2.4.49"}
                      for i in range(3)]}


def findings(t):
    with t.conn() as c:
        return {(r["ext"], r["vuln"]): r for r in rows(c, """
            SELECT a.external_id AS ext, v.external_id AS vuln, f.status, f.updated_at, r.computed_at, r.score, r.inputs
            FROM vulnerability_findings f JOIN assets a ON a.id = f.asset_id
            JOIN vulnerabilities v ON v.id = f.vulnerability_id LEFT JOIN risk_assessments r ON r.finding_id = f.id""")}


def test_matching_and_risk_are_scoped_to_the_assets_that_changed(tenant_a, tenant_b):
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, get_connector("nvd-cve"))
    assert tenant_a.post("/imports/assets", INV).status_code == 201
    tenant_a.drain()
    before = findings(tenant_a)
    assert {k[0] for k in before} == {"s0", "s1", "s2"} and all(v["status"] == "open" and v["computed_at"] is not None for v in before.values())
    ids = {a["external_id"]: a["id"] for a in tenant_a.get("/assets").json()["items"]}
    # Simulate drift nobody has re-matched yet: every http_server component is now a patched version.
    with tenant_a.conn() as c:
        execute(c, "UPDATE software_components SET component_version = '2.4.62'")
        # A scoped match touches only the named asset: the other assets' findings are left exactly as they were.
        counts = match_findings(c, tenant_a.id, [ids["s1"]])
        assert counts["resolved"] >= 1 and counts["open"] == 0
    mid = findings(tenant_a)
    assert all(v["status"] == ("resolved" if k[0] == "s1" else "open") for k, v in mid.items())
    assert all(mid[k]["updated_at"] == before[k]["updated_at"] for k in mid if k[0] != "s1")
    with tenant_a.conn() as c:
        assert match_findings(c, tenant_a.id, [])["resolved"] == 0                 # an empty scope does nothing
        assert match_findings(c, tenant_a.id)["resolved"] >= 2                     # the whole tenant catches up
    assert all(v["status"] == "resolved" for v in findings(tenant_a).values())
    # Risk: importing a change to one asset recomputes that asset only.
    with tenant_a.conn() as c:
        execute(c, "UPDATE software_components SET component_version = '2.4.49'")
        match_findings(c, tenant_a.id)
        recompute(c, tenant_a.id)
    base = findings(tenant_a)
    r = tenant_a.post("/imports/assets", {"assets": [{"external_id": "s2", "name": "s2", "asset_type": "server",
                                                       "criticality": 5, "internet_exposed": True}]})
    assert r.status_code == 201
    with tenant_a.conn() as c:
        queued = rows(c, "SELECT topic, payload, dedup_key FROM outbox WHERE status = 'pending' AND topic = 'risk.recompute'")
    assert [q["payload"] for q in queued] == [{"asset_ids": [ids["s2"]]}] and queued[0]["dedup_key"].startswith("risk.recompute:")
    tenant_a.drain()
    after = findings(tenant_a)
    for k in after:
        if k[0] == "s2":
            assert after[k]["computed_at"] > base[k]["computed_at"] and after[k]["inputs"] != base[k]["inputs"]
            assert after[k]["inputs"]["criticality"] == 5 and after[k]["inputs"]["internet_exposed"] is True
        else:
            assert after[k]["computed_at"] == base[k]["computed_at"] and after[k]["score"] == base[k]["score"]
    # Scoped over every asset gives exactly what the whole-tenant run gives.
    with tenant_a.conn() as c:
        assert recompute(c, tenant_a.id, list(ids.values())) == recompute(c, tenant_a.id) == len(after)
    full = findings(tenant_a)
    assert {k: (v["score"], v["inputs"]) for k, v in full.items()} == {k: (v["score"], v["inputs"]) for k, v in after.items()}
    # Another tenant's asset id in the scope reaches nothing: RLS still bounds the work.
    assert tenant_b.post("/imports/assets", INV).status_code == 201
    tenant_b.drain()
    other = tenant_b.get("/assets").json()["items"][0]["id"]
    with tenant_a.conn() as c:
        assert recompute(c, tenant_a.id, [other]) == 0 and match_findings(c, tenant_a.id, [other]) == {"open": 0, "candidate": 0, "resolved": 0}


def test_scoped_messages_coalesce_by_asset_set_and_fall_back_when_large(tenant_a):
    tenant_a.seed(events=False)
    a, b = (x["id"] for x in tenant_a.get("/assets").json()["items"][:2])
    with tenant_a.conn() as c:
        start = scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'risk.recompute' AND status = 'pending'")
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [a])
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [a])               # same set: coalesced
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [b, a])
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [a, b, a])            # same set, other order: coalesced
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [])                   # nothing changed: nothing queued
        assert scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'risk.recompute' AND status = 'pending'") == start + 2
        enqueue_for_assets(c, tenant_a.id, "risk.recompute", [str(uuid.uuid4()) for _ in range(MAX_SCOPED_ASSETS + 1)])
        whole = rows(c, "SELECT payload FROM outbox WHERE dedup_key = 'risk.recompute' AND status = 'pending'")
        assert [w["payload"] for w in whole] == [{}]                               # too many to list: whole tenant
    assert tenant_a.drain() >= 3


def test_every_foreign_key_column_has_a_leading_index(engines):
    """A referential check cannot use an index that leads with tenant_id; without one led by the
    referencing column, deleting parent rows scans the child table once per row."""
    admin, _ = engines
    with admin.connect() as c:
        missing = rows(c, """
            SELECT c.conrelid::regclass::text AS child, a.attname AS col, c.confrelid::regclass::text AS parent
            FROM pg_constraint c JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
            WHERE c.contype = 'f' AND array_length(c.conkey, 1) = 1
              AND c.connamespace = 'public'::regnamespace
              AND c.confrelid::regclass::text NOT IN ('tenants', 'reference_datasets')
              AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indkey[0] = c.conkey[1])""")
    assert missing == [], missing
