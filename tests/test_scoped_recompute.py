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


def test_scoped_projection_matches_a_whole_tenant_projection(tenant_a, tenant_b):
    """After a change to one asset, projecting just that asset leaves the graph exactly as a
    whole-tenant projection would: reconcile() compares the graph with the source tables in full."""
    from packages.detection.attack import RULE_TECHNIQUES
    from packages.graph import store as gs
    from packages.graph.projection import MAX_SCOPED_ASSETS as MAX_PROJECTED
    from packages.graph.projection import project_tenant, reconcile
    tenant_a.seed()
    tenant_b.seed(events=False)
    web, idp, ws = (tenant_a.asset_id(x) for x in ("demo-web-01", "demo-idp-01", "demo-workstation-01"))
    store = gs.get_store()

    def keys(label):
        return {r["node_key"] for r in store.read(tenant_a.id, gs.Q_SEARCH, label=label, q=None, lim=200)}

    def graph_of(t):
        return ({r["node_key"]: r["state"] for r in store.read(t.id, gs.Q_NODE_STATE)},
                {(r["src_key"], r["rel"], r["dst_key"]): r["state"] for r in store.read(t.id, gs.Q_EDGE_STATE)})

    other_before = graph_of(tenant_b)
    assert other_before[0]

    def scoped(c, ids):
        out = project_tenant(c, tenant_a.id, asset_ids=ids)
        state = reconcile(c, tenant_a.id)
        assert state["consistent"], state
        return out

    with tenant_a.conn() as c:
        for cid in ("mitre-attack", "mitre-d3fend"):
            sync_feed(c, tenant_a.id, get_connector(cid))
        project_tenant(c, tenant_a.id)
        assert reconcile(c, tenant_a.id)["consistent"]
        vulns, techniques, counters = keys("Vulnerability"), keys("Technique"), keys("Countermeasure")
        assert vulns and techniques and counters
        # Nothing changed: a scoped run reads a small part of the tenant and writes nothing.
        idle = scoped(c, [web])
        whole = project_tenant(c, tenant_a.id)
        assert idle["scope"] == "assets" and whole["scope"] == "tenant" and 0 < idle["nodes"] < whole["nodes"]
        assert (idle["nodes_written"], idle["edges_written"], idle["nodes_deleted"], idle["edges_deleted"]) == (0, 0, 0, 0)

        # A rename, a new component and a removed service link, all on one asset.
        execute(c, "UPDATE assets SET name = 'Renamed (synthetic)' WHERE id = :a", a=web)
        execute(c, """INSERT INTO software_components (tenant_id, asset_id, name, vendor, product, component_version, provenance)
                      VALUES (:t, :a, 'extra', 'acip_test_vendor', 'acip_test_product_scoped', '1.0', '{}')""", t=tenant_a.id, a=web)
        execute(c, "DELETE FROM asset_services WHERE asset_id = :a", a=web)
        changed = scoped(c, [web])
        assert (changed["nodes_written"], changed["edges_written"], changed["edges_deleted"]) == (2, 1, 1)

        # A change on another asset is not picked up by this scope, and the full comparison says so.
        execute(c, "UPDATE assets SET name = 'Also renamed (synthetic)' WHERE id = :a", a=idp)
        other = project_tenant(c, tenant_a.id, asset_ids=[web])
        assert other["nodes_written"] == 0 and reconcile(c, tenant_a.id)["outdated"] == 1
        assert scoped(c, [idp])["nodes_written"] == 1

        # The asset loses its findings and alerts: its own nodes go, and so do the reference nodes
        # nothing else points at. Reference nodes another asset still uses stay.
        execute(c, "DELETE FROM incident_alerts WHERE alert_id IN (SELECT id FROM alerts WHERE asset_id = :a)", a=web)
        execute(c, "DELETE FROM alert_events WHERE alert_id IN (SELECT id FROM alerts WHERE asset_id = :a)", a=web)
        execute(c, "DELETE FROM alerts WHERE asset_id = :a", a=web)
        execute(c, "DELETE FROM risk_assessments WHERE finding_id IN (SELECT id FROM vulnerability_findings WHERE asset_id = :a)", a=web)
        execute(c, "DELETE FROM vulnerability_findings WHERE asset_id = :a", a=web)
        gone = scoped(c, [web])
        assert gone["nodes_deleted"] >= 2 and gone["edges_deleted"] >= 3
        left = {r["vuln"] for r in rows(c, """SELECT 'Vulnerability:' || v.external_id AS vuln FROM vulnerability_findings f
                                              JOIN vulnerabilities v ON v.id = f.vulnerability_id""")}
        assert keys("Vulnerability") == left and left < vulns
        # A technique stays only while an alert that maps to it is left. The countermeasures D3FEND
        # relates to a technique do not keep it, and go with it unless another technique uses them.
        left_rules = {r["rule_id"] for r in rows(c, "SELECT DISTINCT rule_id FROM alerts")}
        expected = {f"Technique:{t}" for r in left_rules for t in RULE_TECHNIQUES.get(r, ())}
        assert keys("Technique") == expected and expected < techniques
        assert keys("Countermeasure") < counters

        # An asset that has nothing, an unknown asset and an empty scope are all harmless.
        assert scoped(c, [ws])["nodes_written"] == 0
        assert scoped(c, [str(uuid.uuid4())])["nodes"] == 0
        assert project_tenant(c, tenant_a.id, asset_ids=[])["scope"] == "tenant"
        # Too many assets, or a graph written by an older projection version: the whole tenant is projected.
        assert project_tenant(c, tenant_a.id, asset_ids=[str(uuid.uuid4()) for _ in range(MAX_PROJECTED + 1)])["scope"] == "tenant"
        store.write_all(tenant_a.id, [("MATCH (n:Entity {tenant_id: $t, node_key: $k}) SET n.projection_version = 'old', n.state = 'old'",
                                       {"k": f"Asset:{ws}"})])
        assert project_tenant(c, tenant_a.id, asset_ids=[web])["scope"] == "tenant"
        # Another tenant's graph was never read or written by any of this.
        assert project_tenant(c, tenant_a.id, asset_ids=[tenant_b.asset_id("demo-web-01")])["nodes"] == 0
    # Its graph is exactly as it was. (Whether it matches its source tables is another matter: reference data
    # loaded during this test reaches another tenant's graph only at that tenant's own next projection.)
    assert graph_of(tenant_b) == other_before
    with tenant_b.conn() as c:
        project_tenant(c, tenant_b.id)
        assert reconcile(c, tenant_b.id)["consistent"]


def test_changes_queue_a_projection_of_the_right_size(tenant_a):
    from packages.graph.projection import reconcile
    tenant_a.seed()

    def queued():
        with tenant_a.conn() as c:
            return [r["payload"] for r in rows(c, "SELECT payload FROM outbox WHERE status = 'pending' AND topic = 'graph.project'")]

    web = tenant_a.asset_id("demo-web-01")
    asset = {"external_id": "demo-web-01", "name": "Demo web server 01 (edited)", "asset_type": "server", "criticality": 4}
    assert tenant_a.post("/imports/assets", {"assets": [asset]}).status_code == 201
    assert queued() == [{"asset_ids": [web]}]                      # an asset-only import: that asset
    tenant_a.drain()
    svc = {"external_id": "svc-new", "name": "New service", "owner": "t", "criticality": 2}
    assert tenant_a.post("/imports/assets", {"assets": [asset], "services": [svc]}).status_code == 201
    assert queued() == [{}]                                        # a service changed: the whole tenant
    tenant_a.drain()
    alert = next(a for a in tenant_a.get("/alerts").json()["items"] if a["asset_id"] == web)
    assert tenant_a.patch(f"/alerts/{alert['id']}", {"status": "acknowledged"}).status_code == 200
    assert queued() == [{"asset_ids": [web]}]                      # triage: the alert's asset
    tenant_a.drain()
    with tenant_a.conn() as c:
        assert reconcile(c, tenant_a.id)["consistent"]


def test_case_plan_and_control_changes_project_only_what_changed(tenant_a):
    """Each of these changes queues a projection limited to the records it touched, and after the
    worker has handled it the graph is exactly what a whole-tenant projection would produce."""
    from packages.graph.projection import project_tenant, reconcile
    tenant_a.seed()
    catalog = {"framework": "acip-test-scoped", "framework_version": "1", "data_label": "synthetic", "controls": [
        {"control_ref": "SC-1", "title": "Scoped control one"}, {"control_ref": "SC-2", "title": "Scoped control two"}],
        "obligations": [{"obligation_ref": "SO-1", "obligation_version": "1", "title": "Scoped obligation", "kind": "contract",
                         "requires": ["SC-1", "SC-2"]}]}
    assert tenant_a.post("/imports/compliance", catalog, role="tenant_admin").status_code in (200, 201)
    tenant_a.drain()
    web, idp = tenant_a.asset_id("demo-web-01"), tenant_a.asset_id("demo-idp-01")

    def queued():
        with tenant_a.conn() as c:
            return [r["payload"] for r in rows(c, "SELECT payload FROM outbox WHERE topic = 'graph.project' AND processed_at IS NULL")]

    def settled(*owners):
        """One scoped message naming at least ``owners``; handling it leaves nothing for a whole run to do."""
        msgs = queued()
        assert msgs and all(m.get("asset_ids") for m in msgs), msgs          # no whole-tenant message
        assert {str(o) for o in owners} <= {i for m in msgs for i in m["asset_ids"]}, msgs
        tenant_a.drain()
        with tenant_a.conn() as c:
            assert reconcile(c, tenant_a.id)["consistent"]
            whole = project_tenant(c, tenant_a.id)
        assert (whole["nodes_written"], whole["edges_written"], whole["nodes_deleted"], whole["edges_deleted"]) == (0, 0, 0, 0), whole

    def edges(rel):
        from packages.graph import store as gs
        return {(r["src_key"], r["dst_key"]) for r in gs.get_store().read(tenant_a.id, gs.Q_EDGE_STATE) if r["rel"] == rel}

    with tenant_a.conn() as c:
        project_tenant(c, tenant_a.id)
    alerts = tenant_a.get("/alerts").json()["items"]
    assert alerts
    # A case: its node, its links to the alerts, and the alerts it acknowledged.
    inc = tenant_a.post("/incidents", {"title": "Scoped projection case", "severity": "high", "alert_ids": [alerts[0]["id"]]}).json()
    settled(inc["id"], alerts[0]["asset_id"])
    assert (f"Incident:{inc['id']}", f"Alert:{alerts[0]['id']}") in edges("CONTAINS")
    assert tenant_a.patch(f"/incidents/{inc['id']}", {"status": "investigating"}).status_code == 200
    settled(inc["id"])
    # A plan: every state change projects the plan and its targets.
    plan = tenant_a.post("/plans", {"action_type": "recommend_isolation_review", "target_asset_ids": [web], "rationale": "Scoped projection test plan.",
                                    "expected_outcome": "Owner reviews the asset.", "rollback_description": "Nothing to roll back.",
                                    "incident_id": inc["id"], "idempotency_key": "scoped-projection-1"}).json()
    assert plan.get("id"), plan
    settled(plan["id"], web)
    assert (f"ActionPlan:{plan['id']}", f"Asset:{web}") in edges("TARGETS")
    tenant_a.post(f"/plans/{plan['id']}/simulate")
    settled(plan["id"])
    # A control's scope: set, then changed (the asset that left it loses its relationship).
    controls = {c["control_ref"]: c for c in tenant_a.get("/controls").json()["items"] if c["framework"] == "acip-test-scoped"}
    sc1 = controls["SC-1"]["id"]
    assert tenant_a.post(f"/controls/{sc1}/assets", {"asset_ids": [web, idp]}, role="tenant_admin").status_code == 200
    settled(sc1, web, idp)
    assert {(f"Control:{sc1}", f"Asset:{web}"), (f"Control:{sc1}", f"Asset:{idp}")} <= edges("APPLIES_TO")
    assert tenant_a.post(f"/controls/{sc1}/assets", {"asset_ids": [idp]}, role="tenant_admin").status_code == 200
    settled(sc1, web)
    assert (f"Control:{sc1}", f"Asset:{web}") not in edges("APPLIES_TO")
    # Evidence accepted for a control: the evidence node appears with its relationship.
    ev = tenant_a.post("/evidence", {"description": "scoped projection evidence", "content_text": "synthetic", "classification": "synthetic",
                                     "valid_until": "2099-01-01T00:00:00Z"}).json()
    assert ev.get("id"), ev
    link = tenant_a.post(f"/controls/{sc1}/evidence", {"evidence_id": ev["id"], "result": "pass"}).json()
    assert tenant_a.post(f"/control-evidence/{link['id']}/review", {"decision": "accept"}, role="approver").status_code == 200
    settled(sc1, ev["id"])
    assert (f"Evidence:{ev['id']}", f"Control:{sc1}") in edges("SUPPORTS")
    # An obligation review: the reviewed mapping appears, and disappears when it is withdrawn.
    ob = next(o for o in tenant_a.get("/obligations").json()["items"] if o["obligation_ref"] == "SO-1")
    review = {"applicability": "applicable", "rationale": "Synthetic contract applies.", "reviewed_control_ids": [sc1]}
    assert tenant_a.post(f"/obligations/{ob['id']}/review", review, role="approver").status_code == 200
    settled(ob["id"])
    assert (f"Obligation:{ob['id']}", f"Control:{sc1}") in edges("REQUIRES")
    assert tenant_a.post(f"/obligations/{ob['id']}/review", {**review, "reviewed_control_ids": []}, role="approver").status_code == 200
    settled(ob["id"])
    assert (f"Obligation:{ob['id']}", f"Control:{sc1}") not in edges("REQUIRES")


def test_finding_detection_after_an_import_is_scoped_to_the_touched_assets(tenant_a):
    from packages.detection.engine import detect_findings
    with tenant_a.conn() as c:
        sync_feed(c, tenant_a.id, get_connector("nvd-cve"))
        sync_feed(c, tenant_a.id, get_connector("cisa-kev"))
    assert tenant_a.post("/imports/assets", INV).status_code == 201
    with tenant_a.conn() as c:
        first = rows(c, "SELECT payload FROM outbox WHERE status = 'pending' AND topic = 'detect.findings'")
    ids = {a["external_id"]: a["id"] for a in tenant_a.get("/assets").json()["items"]}
    assert [sorted(q["payload"]["asset_ids"]) for q in first] == [sorted(ids.values())]            # the three imported assets, not the tenant
    tenant_a.drain()
    alerts = lambda: {(a["asset_external_id"], a["rule_id"]) for a in tenant_a.get("/alerts").json()["items"]}  # noqa: E731
    kev = {a for a in alerts() if a[1] == "kev-finding"}
    assert {a[0] for a in kev} == {"s0", "s1", "s2"}, "each asset has a KEV-listed finding and so an alert"
    # A new asset with the same vulnerable component: its alert comes from a message that names only that asset.
    more = {"assets": [{"external_id": "s9", "name": "s9", "asset_type": "server", "criticality": 3}],
            "components": [{"asset": "s9", "name": "httpd", "vendor": "apache", "product": "http_server", "version": "2.4.49"}]}
    assert tenant_a.post("/imports/assets", more).status_code == 201
    s9 = next(a["id"] for a in tenant_a.get("/assets").json()["items"] if a["external_id"] == "s9")
    with tenant_a.conn() as c:
        queued = rows(c, "SELECT payload, dedup_key FROM outbox WHERE status = 'pending' AND topic = 'detect.findings'")
        assert [q["payload"] for q in queued] == [{"asset_ids": [s9]}] and queued[0]["dedup_key"].startswith("detect.findings:")
        scoped = detect_findings(c, tenant_a.id, [s9])
        assert scoped["created"] >= 1 and scoped["unchanged"] == 0                                  # the others were not looked at
        whole = detect_findings(c, tenant_a.id)
        assert whole["created"] == 0 and whole["unchanged"] >= 4                                    # and nothing was missed
    tenant_a.drain()
    assert ("s9", "kev-finding") in alerts()
    # A bundle that touches no asset queues no finding detection at all.
    assert tenant_a.post("/imports/assets", {"services": [{"external_id": "svc-x", "name": "X", "criticality": 2}]}).status_code == 201
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM outbox WHERE status = 'pending' AND topic = 'detect.findings'") == 0
