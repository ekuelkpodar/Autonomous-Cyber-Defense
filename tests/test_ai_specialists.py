"""The specialist registry: every supported entry runs its real handler; the rest say why they cannot."""
import pytest

from packages.aigov import demo, specialists
from packages.aigov.service import AiError
from packages.core.db import scalar

EXPECTED = ["inventory_reconciliation", "threat_summaries", "vulnerability_prioritization", "identity_review", "cloud_evidence",
            "ai_event_analysis", "mcp_governance", "data_protection", "incident_timelines", "dependency_analysis", "simulation",
            "compliance_mapping", "mitigation_planning", "independent_verification", "executive_summaries", "governance_checks"]
UNAVAILABLE = {"threat_summaries", "cloud_evidence", "mitigation_planning", "executive_summaries"}
WRITE_FREE = ("alerts", "ai_decisions", "ai_events", "ai_reviews", "ai_simulations", "ai_snapshots", "action_plans", "alert_labels",
              "product_aliases", "ai_memory_revisions", "ai_retrieval_checks", "risk_assessments")


def test_registry_lists_sixteen_entries_and_marks_what_is_not_available():
    cat = specialists.catalog()
    assert [s["id"] for s in cat["items"]] == EXPECTED and cat["version"] == "specialists-1.0"
    assert {s["id"] for s in cat["items"] if not s["available"]} == UNAVAILABLE
    for s in cat["items"]:
        assert s["owner"] and s["budget_ms"] > 0 and s["evidence"] and s["role"]
        assert (s["unavailable_reason"] is None) == s["available"] and (bool(s["output_keys"]) == s["available"])


def test_every_available_specialist_runs_its_handler_and_writes_nothing_but_one_audit_entry(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        alert_id = str(scalar(c, "SELECT id FROM alerts WHERE rule_id LIKE 'ai-%' ORDER BY created_at LIMIT 1"))
        agent_ref = scalar(c, "SELECT external_id FROM ai_agents ORDER BY external_id LIMIT 1")
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in WRITE_FREE}
        audits = scalar(c, "SELECT count(*) FROM audit_log")
    inputs = {"incident_timelines": {"alert_id": alert_id}, "simulation": {"scenario": {"kind": "paused_agent", "ref": agent_ref}}}
    ran = 0
    for sid in EXPECTED:
        # The audit chain's verdict is kept to those who may read the audit log, here as on GET /audit/verify.
        role = "tenant_admin" if sid == "independent_verification" else "analyst"
        r = tenant_a.post(f"/ai/specialists/{sid}/run", inputs.get(sid, {}), role=role)
        if sid in UNAVAILABLE:
            assert r.status_code == 409 and r.json()["error"]["code"] == "specialist_unavailable", sid
            continue
        assert r.status_code == 200, (sid, r.text)
        out = r.json()
        spec = specialists.BY_ID[sid]
        assert out["status"] == "completed" and all(k in out["result"] for k in spec.output), (sid, out["status"])
        assert "approves nothing" in out["kind_of_result"] and out["elapsed_ms"] <= out["budget_ms"]
        ran += 1
    assert ran == 12
    with tenant_a.conn() as c:
        assert before == {t: scalar(c, f"SELECT count(*) FROM {t}") for t in WRITE_FREE}
        assert scalar(c, "SELECT count(*) FROM audit_log") == audits + ran
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.specialist.run'") == ran
    # Another tenant's alert is not found, and its own run sees none of the first tenant's inventory.
    other = tenant_b.post("/ai/specialists/incident_timelines/run", {"alert_id": alert_id}, role="analyst").json()
    assert other["status"] == "nothing_found" and other["result"] is None
    assert tenant_b.post("/ai/specialists/dependency_analysis/run", {}, role="analyst").json()["result"]["counts"]["agents"] == 0


def test_scope_roles_and_inputs_are_bounded(tenant_a):
    tenant_a.seed()
    assert tenant_a.post("/ai/specialists/governance_checks/run", {}, role="viewer").status_code == 403
    assert tenant_a.post("/ai/specialists/independent_verification/run", {}, role="analyst").status_code == 403
    assert tenant_a.post("/ai/specialists/no_such/run", {}, role="analyst").status_code == 404
    for sid, body in (("governance_checks", {"tenant_id": "x"}), ("ai_event_analysis", {"hours": 100000}),
                      ("incident_timelines", {"alert_id": "1; DROP TABLE alerts"}), ("vulnerability_prioritization", {"top": 5000}),
                      ("simulation", {"scenario": {"kind": "delete_agent", "ref": "x"}})):
        r = tenant_a.post(f"/ai/specialists/{sid}/run", body, role="analyst")
        assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_input", (sid, r.text)


def test_a_specialist_cannot_start_another_and_a_late_or_malformed_result_is_not_delivered(tenant_a, monkeypatch):
    tenant_a.seed()
    seen = {}

    def nested(conn, i, now):
        with pytest.raises(AiError) as e:
            specialists.run(conn, tenant_a.id, tenant_a.users["analyst"], "governance_checks", {})
        seen["code"] = e.value.code
        return {"sources": [], "note": ""}

    def patched(**kw):
        spec = specialists.BY_ID["governance_checks"]
        monkeypatch.setitem(specialists.BY_ID, "governance_checks", specialists.Specialist(**{**spec.__dict__, **kw}))

    with tenant_a.conn() as c:
        patched(handler=nested)
        assert specialists.run(c, tenant_a.id, tenant_a.users["analyst"], "governance_checks", {})["status"] == "completed"
        assert seen["code"] == "nested_specialist"
        patched(handler=lambda conn, i, now: {"sources": []}, budget_ms=-1)
        late = specialists.run(c, tenant_a.id, tenant_a.users["analyst"], "governance_checks", {})
        assert late["status"] == "over_budget" and late["result"] is None
        patched(handler=lambda conn, i, now: {"sources": []}, budget_ms=5000)
        with pytest.raises(AiError) as e:
            specialists.run(c, tenant_a.id, tenant_a.users["analyst"], "governance_checks", {})
        assert e.value.code == "output_contract"
        # The guard is released after a run, including a failed one.
        patched(handler=lambda conn, i, now: {"sources": [], "note": ""})
        assert specialists.run(c, tenant_a.id, tenant_a.users["analyst"], "governance_checks", {})["status"] == "completed"
