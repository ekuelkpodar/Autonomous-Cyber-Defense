"""T04 / T19: tenant isolation at the API and at the database, role enforcement, revocation."""
import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from apps.api.settings import Settings
from packages.core.db import rows

pytestmark = pytest.mark.security

LISTS = ["/assets", "/findings", "/events", "/alerts", "/incidents", "/evidence", "/plans", "/imports",
         "/quarantine", "/risk/assessments", "/graph/nodes"]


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
    for t in (tenant_a, tenant_b):
        _incident(t)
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
        for table in ("assets", "events", "alerts", "audit_log", "graph_nodes", "evidence", "users", "tenants", "outbox"):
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
    assert len(s.production_problems()) == 4
    ok = Settings(env="production", jwt_secret="x" * 40, export_signing_key="y" * 40, dev_auth_enabled=False,
                  database_url="postgresql+psycopg://app:S3parate@db/acip", database_admin_url="postgresql+psycopg://own:0ther@db/acip")
    ok.assert_safe()
