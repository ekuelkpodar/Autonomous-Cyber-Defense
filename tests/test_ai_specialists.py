"""The specialist registry: every supported entry runs its real handler; the rest say why they cannot."""
import pytest

from packages.aigov import demo, specialists
from packages.aigov.service import AiError
from packages.core.db import scalar

EXPECTED = ["inventory_reconciliation", "threat_summaries", "vulnerability_prioritization", "identity_review", "cloud_evidence",
            "ai_event_analysis", "mcp_governance", "data_protection", "incident_timelines", "dependency_analysis", "simulation",
            "compliance_mapping", "mitigation_planning", "independent_verification", "executive_summaries", "governance_checks",
            "risk_coverage_review", "containment_readiness", "response_status", "framework_versions"]
UNAVAILABLE = {"threat_summaries", "mitigation_planning", "executive_summaries"}
WRITE_FREE = ("alerts", "ai_decisions", "ai_events", "ai_reviews", "ai_simulations", "ai_snapshots", "action_plans", "alert_labels",
              "ai_containments", "incidents", "ai_category_mappings", "ai_cloud_resources",
              "product_aliases", "ai_memory_revisions", "ai_retrieval_checks", "risk_assessments")


def test_registry_lists_twenty_entries_and_marks_what_is_not_available():
    cat = specialists.catalog()
    assert [s["id"] for s in cat["items"]] == EXPECTED and cat["version"] == "specialists-1.1" and len(EXPECTED) == 20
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
    incident_id = tenant_a.post("/incidents", {"title": "Synthetic: specialist run", "severity": "low", "alert_ids": [alert_id]}).json()["id"]
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in WRITE_FREE}
        audits = scalar(c, "SELECT count(*) FROM audit_log")
    inputs = {"incident_timelines": {"alert_id": alert_id}, "simulation": {"scenario": {"kind": "paused_agent", "ref": agent_ref}},
              "containment_readiness": {"alert_id": alert_id}, "response_status": {"incident_id": incident_id}}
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
    assert ran == 17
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


def test_containment_readiness_lists_what_a_proposal_would_find_and_proposes_nothing(tenant_a, tenant_b):
    from tests.test_ai_governance import seed
    seed(tenant_a)
    with tenant_a.conn() as c:                               # the seed's denied request req-7 raised an alert
        deny = {"alert_id": str(scalar(c, "SELECT alert_id FROM ai_decisions WHERE request_id = 'req-7' AND alert_id IS NOT NULL"))}
        agent_ref = scalar(c, "SELECT a.external_id FROM ai_decisions d JOIN ai_agents a ON a.id = d.agent_id WHERE d.request_id = 'req-7'")
    run = lambda body, t=tenant_a: t.post("/ai/specialists/containment_readiness/run", body, role="analyst").json()   # noqa: E731
    out = run({"alert_id": deny["alert_id"]})["result"]
    agent = out["agents"][0]
    checks = {c["check"]: c["met"] for c in agent["checks"]}
    assert agent["agent_ref"] == agent_ref and checks["the alert holds a denied request of this agent"] is True
    assert checks["a stored what-if of this agent being paused exists"] is False and checks["the agent has no open containment"] is True
    assert agent["most_this_application_may_do"] == {"LOCAL_ENFORCE": {"level": "A4", "name": "local containment with a second person"},
                                                    "SHADOW": {"level": "A2", "name": agent["most_this_application_may_do"]["SHADOW"]["name"]},
                                                    "OBSERVE": {"level": "A2", "name": agent["most_this_application_may_do"]["OBSERVE"]["name"]}}
    assert "not a proposal" in out["note"] and "another person authorizes" in out["still_needed_from_people"]
    # The narrower actions are listed for what the denied request named, with no what-if stored yet, and nothing is suggested.
    assert agent["narrower_actions"] == [
        {"action": "suspend_delegation", "target": "grant-01", "delegation_of_this_agent": True, "what_if_stored": None},
        {"action": "block_agent_tool", "target": "broker-message", "what_if_stored": None}] and agent["narrower_actions_complete"] is True
    assert "does not suggest" in out["narrower_actions_note"] and "same facts as a pause" in out["hold_for_review_note"]
    # A what-if of the tool for every agent, or of another tool for this agent, is not the one a tool block needs.
    for sc in ({"kind": "tool_unavailable", "ref": "broker-message"}, {"kind": "agent_tool_unavailable", "ref": "load-board", "agent_ref": agent_ref}):
        assert tenant_a.post("/ai/simulations", {"scenario": sc}).status_code == 201
    assert run({"alert_id": deny["alert_id"]})["result"]["agents"][0]["narrower_actions"][1]["what_if_stored"] is None
    exact = tenant_a.post("/ai/simulations", {"scenario": {"kind": "agent_tool_unavailable", "ref": "broker-message", "agent_ref": agent_ref}}).json()["id"]
    assert str(run({"alert_id": deny["alert_id"]})["result"]["agents"][0]["narrower_actions"][1]["what_if_stored"]) == exact
    # After a what-if is stored the check is met; a protected asset shows its ceiling; nothing was proposed along the way.
    sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "paused_agent", "ref": agent_ref}})
    assert sim.status_code == 201, sim.text
    with tenant_a.conn() as c:
        c.exec_driver_sql("UPDATE assets SET safety_class = 'ot' WHERE id = (SELECT asset_id FROM ai_agents WHERE external_id = %s)", (agent_ref,))
    agent = run({"alert_id": deny["alert_id"]})["result"]["agents"][0]
    checks = {c["check"]: c["met"] for c in agent["checks"]}
    assert checks["a stored what-if of this agent being paused exists"] is True and checks["the agent's asset is not OT or safety-critical"] is False
    assert agent["most_this_application_may_do"]["LOCAL_ENFORCE"]["level"] == "A1"
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_containments") == 0
        # An alert that holds no denied request (one raised from a reported event, or any other) lists no agent.
        other = scalar(c, "SELECT id FROM alerts WHERE id NOT IN (SELECT alert_id FROM ai_decisions WHERE alert_id IS NOT NULL) LIMIT 1")
    if other:
        assert run({"alert_id": str(other)})["result"]["agents"] == []
    assert run({"alert_id": deny["alert_id"]}, tenant_b)["status"] == "nothing_found"
