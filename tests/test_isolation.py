"""T04 / T19: tenant isolation at the API and at the database, role enforcement, revocation."""
import json
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from apps.api.settings import Settings
from packages.core.db import rows

pytestmark = pytest.mark.security

LISTS = ["/assets", "/findings", "/events", "/alerts", "/incidents", "/evidence", "/plans", "/imports",
         "/quarantine", "/risk/assessments", "/graph/nodes", "/controls", "/obligations",
         "/ai/assets", "/ai/tools", "/ai/delegations", "/ai/destinations", "/ai/documents", "/ai/snapshots", "/ai/simulations", "/ai/memory", "/ai/retrieval/checks", "/ai/runs", "/ai/decisions", "/ai/reviews"]


def _incident(t):
    alert = t.get("/alerts").json()["items"][0]
    return t.post("/incidents", {"title": "Isolation test case", "severity": "medium", "alert_ids": [alert["id"]]}).json()


def test_t04_tenant_b_cannot_read_tenant_a_objects(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed(events=False)
    inc = _incident(tenant_a)
    ev = tenant_a.post("/evidence", {"content_text": "tenant A note", "classification": "internal", "incident_id": inc["id"]}).json()
    asset = tenant_a.get("/assets").json()["items"][0]
    alert = tenant_a.get("/alerts").json()["items"][0]
    plan = tenant_a.post("/plans", {"incident_id": inc["id"], "action_type": "request_account_review",
        "target_asset_ids": [asset["id"]], "rationale": "isolation test plan rationale", "expected_outcome": "review done",
        "rollback_description": "nothing to roll back", "idempotency_key": "iso-test-0001"}).json()
    node = tenant_a.get("/graph/nodes", params={"label": "Asset"}).json()["items"][0]["node_key"]

    for path in [f"/assets/{asset['id']}", f"/alerts/{alert['id']}", f"/incidents/{inc['id']}",
                 f"/evidence/{ev['id']}", f"/plans/{plan['id']}"]:
        assert tenant_a.get(path).status_code == 200
        r = tenant_b.get(path)
        assert r.status_code == 404, path
        # Same body as a genuinely missing object: no existence disclosure.
        assert tenant_a.slug not in r.text and asset["name"] not in r.text
    r = tenant_b.get("/graph/neighborhood", params={"node_key": node})
    assert r.status_code == 404 and node not in r.text
    # Neo4j has no row-level security: isolation is the tenant binding in every query template.
    from packages.graph import query as gq
    from packages.graph import store as gs
    a_keys = {n["node_key"] for n in gq.search_nodes(tenant_a.id, None, None, 200)}
    b_keys = {n["node_key"] for n in gq.search_nodes(tenant_b.id, None, None, 200)}
    # Public reference nodes (vulnerabilities, techniques, countermeasures) have the same key in every tenant;
    # each tenant still has its own copy, written and read under its own tenant id.
    assert node in a_keys and b_keys and not (a_keys & b_keys - {k for k in a_keys if k.startswith(("Vulnerability:", "Technique:", "Countermeasure:"))})
    assert all(n["props"].get("external_id") != asset["external_id"] or n["node_key"] not in a_keys
               for n in tenant_b.get("/graph/nodes", params={"label": "Asset"}).json()["items"])
    assert gq.neighborhood(tenant_b.id, node, 5, 500) is None
    store = gs.get_store()
    assert store.read(tenant_b.id, gs.Q_NODES, keys=sorted(a_keys - b_keys)) == []
    assert store.read(tenant_b.id, gs.Q_FRONTIER, f=sorted(a_keys - b_keys), rels=None, lim=500) == []
    # A relationship filter is data, never query text.
    hostile = ["SUPPORTS'] OR true OR type(r) IN ['x", "x}) MATCH (m) DETACH DELETE m //"]
    assert gq.neighborhood(tenant_a.id, node, 2, 100, hostile)["edges"] == []
    assert tenant_a.get("/graph/nodes", params={"q": "' OR 1=1 //"}).json()["items"] == []
    assert len(gq.search_nodes(tenant_a.id, None, None, 200)) == len(a_keys)       # nothing was deleted
    # Every template binds the tenant on every node and relationship pattern it touches.
    import re
    for q in gs.TENANT_QUERIES:
        patterns = re.findall(r"\((?:\w*):Entity[^)]*\)|\[r[^\]]*\]", q)
        assert patterns and all("tenant_id: $t" in p for p in patterns if not p.startswith("[r:%s")), q
        assert "$t" in q
    for bad in ("Asset) DETACH DELETE (n", "Unknown", "", "asset`"):
        with pytest.raises(ValueError):
            gs.safe_name(bad, {"Asset", "Asset) DETACH DELETE (n", "asset`", ""})
    assert tenant_b.patch(f"/alerts/{alert['id']}", {"status": "closed"}).status_code == 404
    assert tenant_b.post(f"/plans/{plan['id']}/simulate").status_code == 404
    assert tenant_b.post("/exports", {"incident_id": inc["id"]}).status_code == 404
    assert tenant_b.post("/agent-runs", {"task_type": "incident_summary", "incident_id": inc["id"]}).status_code == 404
    # Cross-tenant references inside a write are refused too.
    r = tenant_b.post("/incidents", {"title": "steal alert", "severity": "low", "alert_ids": [alert["id"]]})
    assert r.status_code == 404
    r = tenant_b.post("/plans", {"action_type": "request_account_review", "target_asset_ids": [asset["id"]],
        "rationale": "cross tenant target attempt", "expected_outcome": "should be denied",
        "rollback_description": "nothing", "idempotency_key": "iso-test-cross-1"})
    assert r.json()["state"] == "DENIED" and r.json()["policy_decision"]["rule"] == "target_out_of_scope"


def test_t04_lists_only_contain_own_tenant(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    catalog = json.loads((Path(__file__).resolve().parents[1] / "fixtures/synthetic/demo_compliance.json").read_text())
    for t in (tenant_a, tenant_b):
        _incident(t)
        assert t.post("/imports/compliance", catalog).status_code == 201
    for path in LISTS:
        for me, other in ((tenant_a, tenant_b), (tenant_b, tenant_a)):
            body = me.get(path).json()
            assert other.id not in str(body), path
            for item in body["items"]:
                if "tenant_id" in item:
                    assert item["tenant_id"] == me.id
    assert tenant_b.id not in tenant_a.get("/audit", role="auditor").text
    assert tenant_b.id not in tenant_a.get("/overview").text


def test_t04_database_rls_fails_closed(tenant_a, tenant_b, engines):
    tenant_a.seed()
    tenant_b.seed(events=False)
    _admin, app = engines
    with app.begin() as conn:  # no tenant context set at all
        for table in ("assets", "events", "alerts", "audit_log", "evidence", "users", "tenants", "outbox",
                      "controls", "obligations", "obligation_controls", "control_evidence", "control_exceptions", "control_assets",
                      "product_aliases", "alert_labels", "tenant_counters", "retention_settings", "rule_change_proposals", "control_countermeasures",
                      "semantic_validations", "semantic_validation_graphs", "ai_cloud_imports", "ai_cloud_resources", "ai_cloud_links",
                      "machine_credentials", "ai_event_batches", "destination_rule_settings", "ai_intake_settings", "ai_containments", "ai_category_mappings", "ai_category_statements",
                      "evidence_custody", "continuity_exercises",
                      "code_scan_imports", "code_findings", "backup_records",
                      "secret_records", "vendors", "vendor_assessments", "vendor_assessment_sources",
                      "access_review_decisions", "provenance_signers", "provenance_attestations", "provenance_subjects",
                      "asset_baselines", "firewall_exports", "firewall_approvals",
                      "device_compliance_imports", "device_compliance_records", "lab_assessments", "lab_assessment_findings",
                      "file_classification_imports", "file_classifications",
                      "encryption_requirements", "encryption_statements", "exercise_imports", "exercise_outcomes"):
            assert rows(conn, f"SELECT 1 FROM {table}") == [], table
    with tenant_b.conn() as conn:
        assert all(str(r["tenant_id"]) == tenant_b.id for r in rows(conn, "SELECT tenant_id FROM assets"))
        # Writing a row for another tenant violates the RLS WITH CHECK clause.
        with pytest.raises(DBAPIError):
            conn.execute(text("INSERT INTO assets (tenant_id, external_id, name, asset_type) VALUES (:t, 'x', 'x', 'x')"),
                         {"t": tenant_a.id})
    with tenant_b.conn() as conn:
        assert conn.execute(text("UPDATE assets SET name = 'pwned' WHERE tenant_id = :t"), {"t": tenant_a.id}).rowcount == 0


def test_audit_log_is_append_only_for_app_role(tenant_a):
    tenant_a.seed()
    for stmt in ("UPDATE audit_log SET reason = 'x'", "DELETE FROM audit_log"):
        with pytest.raises(DBAPIError), tenant_a.conn() as conn:
            conn.execute(text(stmt))
    assert tenant_a.get("/audit/verify", role="auditor").json()["ok"] is True


def test_roles_are_enforced_and_denials_audited(tenant_a):
    tenant_a.seed()
    assert tenant_a.post("/imports/events", {"events": []}, role="viewer").status_code == 403
    assert tenant_a.get("/audit", role="analyst").status_code == 403
    assert tenant_a.post("/connectors/synthetic-advisories/sync", role="analyst").status_code == 403
    assert tenant_a.post("/admin/emergency-stop", {"active": True}, role="approver").status_code == 403
    denials = [a for a in tenant_a.get("/audit", role="auditor", params={"action": "authz."}).json()["items"]]
    assert len(denials) == 4 and all(d["decision"] == "deny" for d in denials)


def test_t19_role_change_and_token_revocation(tenant_a):
    tenant_a.seed(events=False)
    assert tenant_a.post("/imports/events", {"events": []}).status_code == 201
    analyst = tenant_a.users["analyst"]
    old = tenant_a.h("analyst")
    # Admin demotes the analyst: existing tokens stop working immediately (token_version bump).
    assert tenant_a.patch(f"/admin/users/{analyst}", {"role": "viewer"}, role="tenant_admin").status_code == 200
    assert tenant_a.client.get("/api/v1/assets", headers=old).status_code == 401
    tenant_a._tokens.pop("analyst")
    assert tenant_a.post("/imports/events", {"events": []}).status_code == 403  # new token, new role
    # Self-service revocation.
    tok = tenant_a.h("auditor")
    assert tenant_a.client.post("/api/v1/auth/revoke-tokens", headers=tok).status_code == 200
    assert tenant_a.client.get("/api/v1/audit", headers=tok).status_code == 401
    # Disabled users cannot authenticate.
    tenant_a.patch(f"/admin/users/{tenant_a.users['viewer']}", {"status": "disabled"}, role="tenant_admin")
    r = tenant_a.client.post("/api/v1/auth/dev-login", json={"tenant": tenant_a.slug, "email": f"viewer@{tenant_a.slug}.example"})
    assert r.status_code == 401


def test_unauthenticated_and_forged_tokens_rejected(client, tenant_a):
    assert client.get("/api/v1/assets").status_code == 401
    assert client.get("/api/v1/assets", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    import jwt
    forged = jwt.encode({"sub": tenant_a.users["analyst"], "tid": tenant_a.id, "tv": 1, "exp": 9999999999}, "wrong-secret-wrong-secret-wrong-secret", "HS256")
    r = client.get("/api/v1/assets", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated" and r.json()["error"]["request_id"]


def test_production_refuses_dev_defaults():
    s = Settings(env="production")
    with pytest.raises(RuntimeError, match="Refusing to start"):
        s.assert_safe()
    assert len(s.production_problems()) == 6
    good = dict(env="production", jwt_secret="x" * 40, export_signing_key="y" * 40, dev_auth_enabled=False,
                database_url="postgresql+psycopg://app:S3parate@db/acip", database_admin_url="postgresql+psycopg://own:0ther@db/acip",
                neo4j_uri="neo4j+s://graph.internal:7687", neo4j_password="n" * 24)
    Settings(**good).assert_safe()
    # The graph store holds every tenant's projection: no default password, no cleartext transport.
    assert len(Settings(**{**good, "neo4j_uri": "bolt://graph.internal:7687"}).production_problems()) == 1
    assert len(Settings(**{**good, "neo4j_password": "acip_neo4j_dev"}).production_problems()) == 1


def test_a_write_is_committed_before_its_response_is_sent(tenant_a):
    """A client that gets 201 and immediately asks for the new object must find it. The response
    used to be sent before the request's transaction committed, so a fast client could get a 404."""
    import asyncio
    import json

    from apps.api.main import app
    from packages.core.db import scalar
    tenant_a.seed()
    alert = tenant_a.get("/alerts").json()["items"][0]
    body = json.dumps({"title": "Commit ordering", "severity": "low", "alert_ids": [alert["id"]]}).encode()
    seen: dict = {}

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            seen["status"] = message["status"]
        elif message["type"] == "http.response.body" and message.get("body"):
            # The moment the client could first read the answer: look from another connection.
            incident_id = json.loads(message["body"])["id"]
            with tenant_a.conn() as c:
                seen["visible"] = scalar(c, "SELECT count(*) FROM incidents WHERE id = :i", i=incident_id)

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": "/api/v1/incidents", "raw_path": b"/api/v1/incidents", "query_string": b"", "root_path": "",
             "client": ("127.0.0.1", 1), "server": ("127.0.0.1", 80),
             "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                         (b"authorization", tenant_a.h()["Authorization"].encode())]}
    asyncio.run(app(scope, receive, send))
    assert seen == {"status": 201, "visible": 1}


def test_every_route_commits_before_responding():
    """Each use of the request context must end its transaction before the response is sent."""
    import re
    from pathlib import Path
    uses = [(f.name, m.group(0)) for f in Path("apps/api").rglob("*.py")
            for m in re.finditer(r"Depends\(get_ctx[^)]*\)", f.read_text())]
    assert len(uses) >= 60
    assert [u for u in uses if u[1] != 'Depends(get_ctx, scope="function")'] == []


def test_event_counter_is_exact_and_per_tenant(tenant_a, tenant_b):
    """The overview reads the number of events from a counter kept by triggers. It must equal the
    real count after imports, duplicates, deletes and a rolled-back import, for each tenant alone."""
    from packages.core.db import execute, scalar

    def state(t):
        with t.conn() as c:
            return scalar(c, "SELECT count(*) FROM events"), scalar(c, "SELECT events FROM tenant_counters") or 0

    assert tenant_b.get("/overview").json()["events"] == 0          # no counter row yet reads as zero
    tenant_a.seed()
    real, counted = state(tenant_a)
    assert real == counted > 0 and tenant_a.get("/overview").json()["events"] == real
    tenant_a.seed()                                                 # the same events again: all duplicates
    assert state(tenant_a) == (real, real)
    with tenant_a.conn() as c:
        # Events that no alert was built on can be removed (as a retention job would).
        removed = execute(c, "DELETE FROM events WHERE id NOT IN (SELECT event_id FROM alert_events)")
    assert removed > 0 and state(tenant_a) == (real - removed, real - removed)
    try:
        with tenant_a.conn() as c:
            execute(c, """INSERT INTO events (tenant_id, event_id, source, schema_version, observed_at, event_class,
                            severity, classification, asset_id, raw_sha256, provenance)
                          SELECT tenant_id, 'rolled-back', 'test', '1.0', now(), 'test', 'low', 'synthetic', id, 'x', '{}'
                          FROM assets LIMIT 1""")
            assert scalar(c, "SELECT events FROM tenant_counters") == real - removed + 1     # inside the transaction
            raise RuntimeError("abort the transaction")
    except RuntimeError:
        pass
    assert state(tenant_a) == (real - removed, real - removed)
    assert state(tenant_b) == (0, 0)
    with tenant_b.conn() as c:                                      # another tenant's counter is not visible
        assert scalar(c, "SELECT count(*) FROM tenant_counters") == 0
