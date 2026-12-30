"""T11 / T12 / T13 / T16: policy denial, approval integrity, idempotent plans, evidence export."""
import hashlib
import io
import json
import zipfile

import pytest

from apps.api.settings import DEV_EXPORT_KEY
from packages.core.cases import verify_bundle
from packages.core.db import execute, rows, scalar
from packages.domain.states import (
    FUTURE_EXECUTION_STATES,
    PLAN_TRANSITIONS,
    InvalidTransition,
    assert_transition,
)
from packages.policy.engine import PERMISSIONS, PolicyConfig, authorize, evaluate_plan
from packages.policy.registry import ACTIONS

pytestmark = pytest.mark.security
STD = [{"id": "1", "safety_class": "standard"}]
OT = [{"id": "2", "safety_class": "ot"}]


def ev(action, targets=STD, role="analyst", n=None, stop=False, cfg=PolicyConfig()):
    return evaluate_plan(action_type=action, actor_role=role, targets=targets,
                         requested_target_count=len(targets) if n is None else n, emergency_stop=stop, config=cfg)


def test_t11_policy_default_deny_matrix():
    assert ev("request_account_review").allow and ev("request_account_review").rule == "r2_internal_simulation"
    assert ev("no_such_action").rule == "unknown_action"
    assert ev("isolate_endpoint").rule == "class_ceiling"                    # R3 denied in MVP
    assert ev("modify_firewall_rule").rule == "class_ceiling"
    assert ev("ot_setpoint_change").rule == "r4_prohibited"
    assert ev("request_account_review", n=2).rule == "target_out_of_scope"   # a target outside the tenant
    assert ev("request_account_review", targets=[]).rule == "target_out_of_scope"
    for role in ("viewer", "auditor", "approver", None, "root"):
        assert ev("request_account_review", role=role).rule == "role_denied"
    assert ev("recommend_isolation_review", targets=OT).rule == "safety_observation_only"
    # Even if a future build raised the class ceiling, these independent rules still deny.
    future = PolicyConfig(max_allowed_class="R3")
    assert ev("isolate_endpoint", cfg=future).allow
    assert ev("isolate_endpoint", cfg=future, stop=True).rule == "emergency_stop"
    assert ev("isolate_endpoint", cfg=future, targets=OT).rule == "safety_observation_only"
    assert ev("ot_setpoint_change", cfg=PolicyConfig(max_allowed_class="R4")).rule == "r4_prohibited"
    assert not authorize("analyst", "made.up").allow and not authorize(None, "tenant.read").allow
    assert all(cls in ("R0", "R1", "R2") for cls, _ in PERMISSIONS.values())
    assert not any(a.external_write for a in ACTIONS.values() if a.policy_class == "R2")


def test_state_machine_has_no_execution_path():
    for s in FUTURE_EXECUTION_STATES:
        assert s not in PLAN_TRANSITIONS
        with pytest.raises(InvalidTransition):
            assert_transition("APPROVED", s)
    with pytest.raises(InvalidTransition):
        assert_transition("DRAFT", "APPROVED")
    with pytest.raises(InvalidTransition):
        assert_transition("VALIDATED", "VERIFIED_SIMULATION")
    assert PLAN_TRANSITIONS["VERIFIED_SIMULATION"] == set()


def body(t, action="recommend_isolation_review", asset="demo-web-01", key="plan-key-0001", **over):
    return {"action_type": action, "target_asset_ids": [t.asset_id(asset)],
            "rationale": "Synthetic test rationale for the proposed review.", "expected_outcome": "Owner reviews the asset.",
            "rollback_description": "No external change is made; nothing to roll back.", "idempotency_key": key, **over}


def to_review(t, **kw):
    plan = t.post("/plans", body(t, **kw)).json()
    assert plan["state"] == "VALIDATED", plan
    plan = t.post(f"/plans/{plan['id']}/simulate").json()
    assert plan["state"] == "REVIEW_REQUIRED", plan
    return plan


def test_happy_path_ends_in_verified_simulation_never_executed(tenant_a):
    tenant_a.seed()
    plan = to_review(tenant_a)
    sim = plan["simulation_summary"]
    assert sim["mode"] == "simulation" and sim["executed"] is False and sim["external_changes"] == "none"
    assert [a["name"] for a in sim["impact"]["affected"]] == ["Customer Portal (synthetic)"]
    r = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]}, role="approver")
    assert r.status_code == 200 and r.json()["outcome"] == "approved_verified"
    assert r.json()["plan"]["state"] == "VERIFIED_SIMULATION"
    trail = [a["action"] for a in tenant_a.get("/audit", role="auditor", params={"object_id": plan["id"]}).json()["items"]]
    assert trail[::-1] == ["plan.draft", "plan.validated", "plan.simulated", "plan.review_required", "plan.approved", "plan.verified_simulation"]
    assert not any(s in str(trail).upper() for s in ("EXECUT", "SUCCEEDED"))
    # Terminal: cannot be simulated or reviewed again.
    assert tenant_a.post(f"/plans/{plan['id']}/simulate").status_code == 409
    again = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]}, role="approver")
    assert again.status_code == 409 and again.json()["outcome"] == "refused_invalid_state"


def test_t11_external_ot_and_kill_switch_are_denied_via_api(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    r = tenant_a.post("/plans", body(tenant_a, action="isolate_endpoint", key="t11-external-1")).json()
    assert r["state"] == "DENIED" and r["policy_decision"]["rule"] == "class_ceiling"
    r = tenant_a.post("/plans", body(tenant_a, action="ot_setpoint_change", key="t11-r4-0001")).json()
    assert r["state"] == "DENIED" and r["policy_decision"]["rule"] == "r4_prohibited"
    # Observation-only OT asset: denied, and an approver cannot override.
    tenant_b.post("/imports/assets", {"assets": [{"external_id": "plc-1", "name": "PLC", "asset_type": "plc", "safety_class": "ot"}]})
    r = tenant_b.post("/plans", body(tenant_b, asset="plc-1", key="t11-ot-00001")).json()
    assert r["state"] == "DENIED" and r["policy_decision"]["rule"] == "safety_observation_only"
    rv = tenant_b.post(f"/plans/{r['id']}/review", {"decision": "approve", "digest": "0" * 64}, role="tenant_admin")
    assert rv.status_code == 409 and rv.json()["outcome"] == "refused_invalid_state" and rv.json()["plan"]["state"] == "DENIED"
    assert tenant_b.post(f"/plans/{r['id']}/simulate").status_code == 409
    # Asset reclassified as safety-critical AFTER validation: re-evaluation at simulate denies.
    p = tenant_a.post("/plans", body(tenant_a, key="t11-reclass-1")).json()
    with tenant_a.conn() as c:
        execute(c, "UPDATE assets SET safety_class = 'safety_critical' WHERE external_id = 'demo-web-01'")
    assert tenant_a.post(f"/plans/{p['id']}/simulate").json()["state"] == "DENIED"
    denied = tenant_a.get("/audit", role="auditor", params={"action": "plan.denied"}).json()["items"]
    assert len(denied) == 3 and all(d["decision"] == "deny" and d["policy_version"] for d in denied)
    # Emergency stop is an admin-only, audited switch.
    assert tenant_a.post("/admin/emergency-stop", {"active": True}, role="tenant_admin").json() == {"emergency_stop": True}
    assert tenant_a.get("/overview").json()["emergency_stop"] is True
    assert tenant_a.post("/plans", body(tenant_a, action="isolate_endpoint", asset="demo-idp-01", key="t11-stop-0001")).json()["state"] == "DENIED"
    # No route exists that could execute anything.
    paths = tenant_a.client.get("/api/v1/openapi.json").json()["paths"]
    assert not [p for p in paths if "execute" in p or "rollback" in p]


def test_t12_tampered_expired_same_actor_and_wrong_role_approvals(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed(events=False)
    # wrong digest
    p1 = to_review(tenant_a, key="t12-digest-01")
    r = tenant_a.post(f"/plans/{p1['id']}/review", {"decision": "approve", "digest": "f" * 64}, role="approver")
    assert r.status_code == 409 and r.json()["outcome"] == "refused_digest_mismatch" and r.json()["plan"]["state"] == "INVALID"
    # plan altered after simulation (targets widened directly in the database)
    p2 = to_review(tenant_a, key="t12-tamper-01")
    with tenant_a.conn() as c:
        execute(c, "UPDATE action_plans SET target_asset_ids = target_asset_ids || CAST(:x AS jsonb) WHERE id = :i",
                x=f'["{tenant_a.asset_id("demo-idp-01")}"]', i=p2["id"])
    r = tenant_a.post(f"/plans/{p2['id']}/review", {"decision": "approve", "digest": p2["approval_digest"]}, role="approver")
    assert r.json()["outcome"] == "refused_digest_mismatch" and r.json()["plan"]["state"] == "INVALID"
    # author approving their own plan
    p3 = tenant_a.post("/plans", body(tenant_a, key="t12-self-0001"), role="tenant_admin").json()
    p3 = tenant_a.post(f"/plans/{p3['id']}/simulate", role="tenant_admin").json()
    r = tenant_a.post(f"/plans/{p3['id']}/review", {"decision": "approve", "digest": p3["approval_digest"]}, role="tenant_admin")
    assert r.json()["outcome"] == "refused_same_actor" and r.json()["plan"]["state"] == "REVIEW_REQUIRED"
    # analyst role cannot review at all
    assert tenant_a.post(f"/plans/{p3['id']}/review", {"decision": "approve", "digest": p3["approval_digest"]}).status_code == 403
    # expired
    p4 = to_review(tenant_a, key="t12-expire-01")
    with tenant_a.conn() as c:
        execute(c, "UPDATE action_plans SET expires_at = now() - interval '1 minute' WHERE id = :i", i=p4["id"])
    r = tenant_a.post(f"/plans/{p4['id']}/review", {"decision": "approve", "digest": p4["approval_digest"]}, role="approver")
    assert r.json()["outcome"] == "refused_expired" and r.json()["plan"]["state"] == "EXPIRED"
    # wrong tenant: another tenant's approver, even with the right digest
    p5 = to_review(tenant_a, key="t12-tenant-01")
    r = tenant_b.post(f"/plans/{p5['id']}/review", {"decision": "approve", "digest": p5["approval_digest"]}, role="approver")
    assert r.status_code == 404
    assert tenant_a.get(f"/plans/{p5['id']}").json()["state"] == "REVIEW_REQUIRED"
    # state changed between simulation and approval -> verification fails, never "verified"
    with tenant_a.conn() as c:
        execute(c, "DELETE FROM asset_services WHERE asset_id = :a", a=tenant_a.asset_id("demo-web-01"))
    r = tenant_a.post(f"/plans/{p5['id']}/review", {"decision": "approve", "digest": p5["approval_digest"]}, role="approver")
    assert r.json()["outcome"] == "approved_verification_failed" and r.json()["plan"]["state"] == "FAILED"
    # every refusal is recorded and audited
    with tenant_a.conn() as c:
        outcomes = sorted(r["outcome"] for r in rows(c, "SELECT outcome FROM plan_reviews"))
        assert outcomes == ["approved", "refused_digest_mismatch", "refused_digest_mismatch", "refused_expired", "refused_same_actor"]
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action IN ('plan.invalid','plan.expired','plan.review_refused','plan.failed') AND decision = 'deny'") == 5
    # explicit reject
    p6 = to_review(tenant_a, asset="demo-idp-01", key="t12-reject-01")
    r = tenant_a.post(f"/plans/{p6['id']}/review", {"decision": "reject", "digest": p6["approval_digest"], "comment": "not needed"}, role="approver")
    assert r.status_code == 200 and r.json()["plan"]["state"] == "REJECTED"


def test_t13_duplicate_plan_submission_is_one_logical_plan(tenant_a):
    tenant_a.seed(events=False)
    b = body(tenant_a, action="open_patch_review", key="t13-dup-00001")
    first = tenant_a.post("/plans", b)
    second = tenant_a.post("/plans", b)
    assert (first.status_code, second.status_code) == (201, 200) and first.json()["id"] == second.json()["id"]
    conflict = tenant_a.post("/plans", {**b, "rationale": "A different rationale under the same key."})
    assert conflict.status_code == 409 and conflict.json()["error"]["code"] == "idempotency_conflict"
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM action_plans") == 1
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'plan.draft'") == 1
    # Simulating twice does not create a second simulation or review cycle.
    assert tenant_a.post(f"/plans/{first.json()['id']}/simulate").json()["state"] == "REVIEW_REQUIRED"
    assert tenant_a.post(f"/plans/{first.json()['id']}/simulate").status_code == 409
    # Unknown fields (e.g. a smuggled command) are rejected by the schema.
    assert tenant_a.post("/plans", {**b, "idempotency_key": "t13-cmd-00001", "command": "rm -rf /"}).status_code == 422
    # Precondition failure: no open finding on the target -> FAILED, not reviewable.
    p = tenant_a.post("/plans", body(tenant_a, action="open_patch_review", asset="demo-idp-01", key="t13-pre-00001")).json()
    assert tenant_a.post(f"/plans/{p['id']}/simulate").json()["state"] == "FAILED"


def test_t16_export_manifest_verifies_and_contains_no_other_tenant_data(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    def case(t):
        alerts = t.get("/alerts").json()["items"]
        inc = t.post("/incidents", {"title": f"Case for {t.slug}", "severity": "high", "alert_ids": [a["id"] for a in alerts]}).json()
        t.post("/evidence", {"content_text": f"analyst note for {t.slug}", "classification": "internal", "incident_id": inc["id"]})
        return inc
    inc_a, inc_b = case(tenant_a), case(tenant_b)
    plan = to_review(tenant_a, key="t16-plan-0001", incident_id=inc_a["id"])
    exp = tenant_a.post("/exports", {"incident_id": inc_a["id"]})
    assert exp.status_code == 201 and "path" not in exp.json()
    dl = tenant_a.get(f"/exports/{exp.json()['id']}/download")
    assert dl.status_code == 200 and dl.headers["content-type"] == "application/zip"
    res = verify_bundle(dl.content, DEV_EXPORT_KEY)
    assert res == {"ok": True, "problems": [], "signature_checked": True, "note": None, "files": 7, "tenant_id": tenant_a.id}
    z = zipfile.ZipFile(io.BytesIO(dl.content))
    everything = b"".join(z.read(n) for n in z.namelist()).decode()
    assert tenant_b.id not in everything and tenant_b.slug not in everything and inc_b["id"] not in everything
    assert plan["id"] in everything and f"analyst note for {tenant_a.slug}" in everything and "fixture://auth/001" in everything
    # Tampering is detected: by file hash, and by signature if the manifest is rewritten.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as out:
        for n in z.namelist():
            out.writestr(n, z.read(n).replace(b"high", b"low ") if n == "incident.json" else z.read(n))
    assert verify_bundle(buf.getvalue(), DEV_EXPORT_KEY)["problems"] == ["hash mismatch incident.json"]
    assert verify_bundle(dl.content, "wrong-key")["problems"] == ["manifest signature invalid"]
    # Without the key nothing was shown about who made it: that is not a pass, even with every file matching.
    unkeyed = verify_bundle(dl.content)
    assert unkeyed["ok"] is None and unkeyed["problems"] == [] and "Not a pass" in unkeyed["note"]
    # A rewritten bundle (file and manifest changed together) is exactly what the key is for.
    manifest = json.loads(z.read("manifest.json"))
    forged_file = z.read("incident.json").replace(b"high", b"low ")
    manifest["files"]["incident.json"]["sha256"] = hashlib.sha256(forged_file).hexdigest()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as out:
        for n in z.namelist():
            out.writestr(n, forged_file if n == "incident.json" else json.dumps(manifest).encode() if n == "manifest.json" else z.read(n))
    assert verify_bundle(buf.getvalue())["ok"] is None and verify_bundle(buf.getvalue(), DEV_EXPORT_KEY)["ok"] is False
    # A second entry under a name already present, a file the manifest does not list, and a removed file are each found.
    import warnings
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as out, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        out.writestr("incident.json", forged_file)
        for n in z.namelist():
            out.writestr(n, z.read(n))
        out.writestr("added.txt", b"x")
    found = verify_bundle(buf.getvalue(), DEV_EXPORT_KEY)
    assert found["ok"] is False and found["problems"] == ["file occurs more than once incident.json", "unlisted file added.txt"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as out:
        for n in z.namelist():
            if n != "events.json":
                out.writestr(n, z.read(n))
    assert verify_bundle(buf.getvalue(), DEV_EXPORT_KEY)["problems"] == ["missing file events.json"]
    # Other tenants cannot download it; viewers cannot export.
    assert tenant_b.get(f"/exports/{exp.json()['id']}/download").status_code == 404
    assert tenant_a.post("/exports", {"incident_id": inc_a["id"]}, role="viewer").status_code == 403


def test_incident_workflow_and_timeline(tenant_a):
    tenant_a.seed()
    alerts = tenant_a.get("/alerts").json()["items"]
    inc = tenant_a.post("/incidents", {"title": "Workflow case", "severity": "high", "alert_ids": [a["id"] for a in alerts]}).json()
    d = tenant_a.get(f"/incidents/{inc['id']}").json()
    kinds = [t["kind"] for t in d["timeline"]]
    assert kinds.count("event") == 7 and kinds.count("alert") == 3 and "case" in kinds
    assert d["timeline"] == sorted(d["timeline"], key=lambda t: t["at"])
    assert all(t["evidence_ref"] for t in d["timeline"] if t["kind"] == "event")
    assert all(a["status"] == "acknowledged" for a in d["alerts"])
    assert tenant_a.patch(f"/incidents/{inc['id']}", {"status": "contained_simulated"}).status_code == 409
    assert tenant_a.patch(f"/incidents/{inc['id']}", {"status": "investigating"}).status_code == 200
    assert tenant_a.patch(f"/incidents/{inc['id']}", {"status": "closed", "disposition": "benign"}).json()["status"] == "closed"
    ev = tenant_a.post("/evidence", {"uri": "s3://bucket/x", "sha256": "a" * 64, "classification": "internal",
                                      "valid_until": "2020-01-01T00:00:00Z"}).json()
    assert tenant_a.post("/evidence", {"classification": "internal"}).status_code == 422
    assert tenant_a.post("/evidence", {"content_text": "x", "sha256": "b" * 64, "classification": "internal"}).status_code == 422
    listed = {e["id"]: e for e in tenant_a.get("/evidence").json()["items"]}
    assert listed[ev["id"]]["expired"] is True  # expired evidence is flagged; T15 itself is in test_compliance.py
    # A closed incident takes no more evidence, and a disposition has a length.
    late = tenant_a.post("/evidence", {"content_text": "synthetic late note", "classification": "synthetic", "incident_id": inc["id"]})
    assert late.status_code == 409 and late.json()["error"]["code"] == "invalid_state"
    inc2 = tenant_a.post("/incidents", {"title": "Second case", "severity": "low", "alert_ids": []}).json()
    assert tenant_a.patch(f"/incidents/{inc2['id']}", {"status": "investigating", "disposition": "x" * 2001}).status_code == 422
    # Two status changes at once: the second waits for the first and is judged on its result, so a closed case stays closed.
    import threading

    from packages.core import cases
    assert tenant_a.patch(f"/incidents/{inc2['id']}", {"status": "investigating"}).status_code == 200
    result = {}

    def second():
        try:
            with tenant_a.conn() as c2:
                cases.set_incident_status(c2, tenant_a.id, tenant_a.users["analyst"], inc2["id"], "contained_simulated", None)
            result["second"] = "changed"
        except cases.CaseError as e:
            result["second"] = e.code

    with tenant_a.conn() as c1:
        cases.set_incident_status(c1, tenant_a.id, tenant_a.users["analyst"], inc2["id"], "closed", None)
        t = threading.Thread(target=second)
        t.start()
        t.join(0.5)
        assert t.is_alive()                                           # waiting on the first change
    t.join(10)
    assert result == {"second": "invalid_state"}
    assert tenant_a.get(f"/incidents/{inc2['id']}").json()["status"] == "closed"


def test_api_contract_errors_pagination_and_catalogs(tenant_a):
    tenant_a.seed()
    r = tenant_a.get("/assets/not-a-uuid")
    assert r.status_code == 404 and set(r.json()["error"]) == {"code", "message", "request_id", "details"}
    assert r.headers["x-request-id"] == r.json()["error"]["request_id"]
    p1 = tenant_a.get("/events", params={"limit": 3}).json()
    p2 = tenant_a.get("/events", params={"limit": 3, "cursor": p1["next_cursor"]}).json()
    p3 = tenant_a.get("/events", params={"limit": 3, "cursor": p2["next_cursor"]}).json()
    ids = [e["id"] for p in (p1, p2, p3) for e in p["items"]]
    assert len(ids) == len(set(ids)) == 8 and p3["next_cursor"] is None
    assert tenant_a.get("/events", params={"cursor": "garbage"}).status_code == 400
    assert len(tenant_a.get("/events", params={"q": "drift"}).json()["items"]) == 1
    assert len(tenant_a.get("/events", params={"event_class": "authentication", "outcome": "failure"}).json()["items"]) == 6
    caps = tenant_a.get("/capabilities").json()["items"]
    assert len(caps) == 100 and {c["status"] for c in caps} == {"planned", "fixture-only"}
    assert sum(c["status"] != "planned" for c in caps) == 23
    assert all(c["implementation"] and c["acceptance_tests"] for c in caps if c["status"] != "planned")
    tools = tenant_a.get("/tools").json()["items"]
    assert len(tools) == 100 and [t["name"] for t in tools if t["integration_status"] != "planned"] == ["Known Exploited Vulnerabilities (KEV)", "MITRE ATT&CK", "MITRE D3FEND", "Neo4j", "NIST National Vulnerability Database"]
    assert tenant_a.client.get("/api/v1/health/live").json() == {"status": "ok"}
    assert tenant_a.client.get("/api/v1/health/ready").json()["status"] == "ready"
    feeds = {f["connector_id"]: f for f in tenant_a.get("/connectors").json()["feeds"]}
    assert feeds["synthetic-advisories"]["freshness"] == "static_fixture" and feeds["synthetic-advisories"]["data_classification"] == "synthetic"
    r = tenant_a.post("/connectors/synthetic-advisories/sync", role="tenant_admin")
    assert r.status_code == 200 and r.json()["status"] == "unchanged"
    assert tenant_a.post("/connectors/nope/sync", role="tenant_admin").status_code == 404


def test_a_plan_can_cite_what_if_runs_as_context_and_nothing_else_changes(tenant_a, tenant_b):
    from packages.workflows.plans import approval_digest
    tenant_a.seed()
    tenant_b.seed()
    ranking = tenant_a.post("/simulations/protection-options", {"name": "Which asset matters", "asset_failure_probability": 0.2,
                                                                "trials": 200, "seed": 3}).json()
    plain = to_review(tenant_a, key="plan-no-citation-1")
    cited = to_review(tenant_a, key="plan-with-citation", simulation_run_ids=[ranking["id"]])
    assert cited["simulation_run_ids"] == [ranking["id"]] and plain["simulation_run_ids"] == []
    assert cited["policy_decision"] == plain["policy_decision"]                   # the policy decision does not read a citation
    detail = tenant_a.get(f"/plans/{cited['id']}").json()
    assert detail["cited_simulations"] == [{"id": ranking["id"], "name": "Which asset matters", "model_version": "protection-options-1.3",
                                            "created_at": detail["cited_simulations"][0]["created_at"], "stored": True}]
    # The reviewer approves the citation with the rest: the digest covers it, and a plan without one keeps its old digest.
    with tenant_a.conn() as c:
        from packages.core.db import one
        row = one(c, "SELECT * FROM action_plans WHERE id = CAST(:i AS uuid)", i=cited["id"])
        assert approval_digest(row) == cited["approval_digest"]
        assert approval_digest({**row, "simulation_run_ids": []}) != cited["approval_digest"]
        bare = one(c, "SELECT * FROM action_plans WHERE id = CAST(:i AS uuid)", i=plain["id"])
        without_column = {k: v for k, v in bare.items() if k != "simulation_run_ids"}
        assert approval_digest(without_column) == approval_digest(bare) == plain["approval_digest"]
    r = tenant_a.post(f"/plans/{cited['id']}/review", {"decision": "approve", "digest": cited["approval_digest"]}, role="approver")
    assert r.status_code == 200 and r.json()["outcome"] == "approved_verified"
    # Another tenant's run, or one that does not exist, makes the plan invalid; it is never silently dropped.
    foreign = tenant_b.post("/simulations/outage", {"name": "other tenant run", "asset_failure_probability": 0.1, "trials": 50, "seed": 1}).json()
    for n, bad in enumerate((foreign["id"], "00000000-0000-0000-0000-000000000000")):
        p = tenant_a.post("/plans", body(tenant_a, key=f"plan-bad-citation-{n}", simulation_run_ids=[bad])).json()
        assert p["state"] == "INVALID"
    assert tenant_a.post("/plans", body(tenant_a, key="plan-too-many-cites", simulation_run_ids=[ranking["id"]] * 11)).status_code == 422
    # Citing a favourable run does not get a denied action through.
    denied = tenant_a.post("/plans", body(tenant_a, action="isolate_endpoint", key="plan-denied-cited", simulation_run_ids=[ranking["id"]])).json()
    assert denied["state"] == "DENIED"
    # Same key, same request: the same plan. Same key with a citation added: a conflict, not a quiet change.
    again = tenant_a.post("/plans", body(tenant_a, key="plan-no-citation-1"))
    assert again.status_code == 200 and again.json()["id"] == plain["id"]
    assert tenant_a.post("/plans", body(tenant_a, key="plan-no-citation-1", simulation_run_ids=[ranking["id"]])).status_code == 409


def test_an_id_written_in_upper_case_is_the_same_id(tenant_a):
    from packages.domain.contracts import PlanCreate
    tenant_a.seed()
    a = tenant_a.asset_id("demo-web-01")
    body = PlanCreate(action_type="request_account_review", target_asset_ids=[a, a.upper()], rationale="synthetic test of id spelling",
                      expected_outcome="the owner reviews the account", rollback_description="nothing to roll back", idempotency_key="k-upper-1")
    assert body.target_asset_ids == [a, a]
    r = tenant_a.post("/plans", body.model_dump(mode="json"), role="analyst")
    assert r.status_code == 201, r.text
    assert r.json()["target_asset_ids"] == [a] and r.json()["state"] not in ("DENIED", "INVALID")


def test_the_export_check_script_exits_two_without_a_key_and_treats_an_empty_key_as_none(tmp_path):
    import os
    import subprocess
    import sys

    from packages.core.cases import sign_manifest
    from packages.core.hashing import sha256_bytes
    body = b'{"synthetic": true}'
    manifest = json.dumps({"tenant_id": "t", "files": {"a.json": {"sha256": sha256_bytes(body)}}}).encode()
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as z:
        z.writestr("a.json", body)
        z.writestr("manifest.json", manifest)
        z.writestr("manifest.sig", sign_manifest(manifest, ""))          # made by someone who holds no key at all
    env = {k: v for k, v in os.environ.items() if k != "ACIP_EXPORT_SIGNING_KEY"}

    def run(*args, **extra):
        return subprocess.run([sys.executable, "scripts/verify_export.py", str(bundle), *args], env={**env, **extra},
                              capture_output=True, text=True, check=False).returncode
    assert run() == 2 and run("--key", "") == 2 and run(ACIP_EXPORT_SIGNING_KEY="") == 2
    assert run("--key", "some-key") == 1 and run(ACIP_EXPORT_SIGNING_KEY="some-key") == 1


def test_a_plan_that_names_an_incident_outside_the_tenant_is_invalid_and_keeps_no_link_to_it(tenant_a, tenant_b):
    # Found by the reference sweep: the foreign key accepted another tenant's incident (it is checked without row-level
    # security) and failed the request for an id that exists nowhere. Both now get the same answer.
    tenant_a.seed()
    tenant_b.seed()
    alert = tenant_b.get("/alerts?limit=1").json()["items"]
    foreign = tenant_b.post("/incidents", {"title": "Synthetic: other tenant", "severity": "low", "alert_ids": [a["id"] for a in alert]}).json()["id"]
    answers = []
    for n, bad in enumerate((foreign, "00000000-0000-0000-0000-000000000000")):
        r = tenant_a.post("/plans", body(tenant_a, key=f"plan-bad-incident-{n}", incident_id=bad))
        assert r.status_code == 201, r.text
        p = r.json()
        assert p["state"] == "INVALID" and p["incident_id"] is None and p["provenance"]["incident_asked_for_not_in_tenant"] == bad
        answers.append({k: v for k, v in p.items() if k in ("state", "incident_id", "policy_decision")})
    assert answers[0] == answers[1]                                  # nothing tells an existing id from one that exists nowhere
    with tenant_b.conn() as c:
        from packages.core.db import scalar
        assert scalar(c, "SELECT count(*) FROM incident_timeline WHERE incident_id = CAST(:i AS uuid) AND kind = 'plan'", i=foreign) == 0
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM incident_timeline WHERE kind = 'plan'") == 0
        said = scalar(c, "SELECT reason FROM audit_log WHERE action = 'plan.invalid' ORDER BY seq DESC LIMIT 1")
    assert said == "incident not found in tenant"
