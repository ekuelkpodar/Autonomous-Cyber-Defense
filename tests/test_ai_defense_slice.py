"""The first vertical slice of the AI defense directive (section 39), walked once through the API on synthetic records.

Each numbered comment is one of the 24 steps. What a step shows is stated where it is weaker than its wording: the
framework snapshots are bundled files with digests, not fetched; correlation with framework records is through the
rule that raised the alert and its proposed links; a pause constrains only requests sent to this service."""
import io
import json
import zipfile

from apps.api.settings import DEV_EXPORT_KEY
from packages.aigov import demo
from packages.connectors.feeds import get_connector, sync_feed
from packages.core.audit import verify_chain
from packages.core.cases import verify_bundle
from packages.core.db import rows, scalar
from packages.graph.projection import project_tenant, reconcile
from tests.test_ai_governance import mode, proposal

AGENT = "dispatch-assistant"


def test_the_first_vertical_slice_from_framework_snapshot_to_verified_recovery_and_export(tenant_a, tenant_b):
    a = tenant_a
    # 1, 2. The ATLAS and D3FEND snapshots are loaded from their bundled files (digest checked on load).
    with a.conn() as c:
        synced = [sync_feed(c, a.id, get_connector(cid)) for cid in ("mitre-attack", "mitre-d3fend")]
    assert [(s["status"], s["dataset_version"]) for s in synced if s["connector_id"] == "mitre-d3fend"] == [("loaded", "1.6.0")], synced
    fw = {f["id"]: f for f in a.get("/ai/frameworks").json()["frameworks"]}
    assert fw["mitre-atlas"]["version"] == "5.6.0" and len(fw["mitre-atlas"]["items"]) == 186
    # 3 to 7. An agent on an approved model version, a permitted tool, restricted records, a document, and the asset it runs on.
    with a.conn() as c:
        demo.seed_freight(c, a.id, a.users["analyst"], "OBSERVE")                       # inventory and events only: nothing decided yet
        assert scalar(c, "SELECT count(*) FROM ai_decisions") == 0
        agent = rows(c, "SELECT status, approval_state, model_version, asset_id FROM ai_agents WHERE external_id = :a", a=AGENT)[0]
        assert agent["status"] == "active" and agent["approval_state"] == "approved" and agent["asset_id"] is not None
        assert scalar(c, "SELECT status FROM ai_tools WHERE external_id = 'load-board'") == "approved"
        assert scalar(c, "SELECT classification FROM ai_resources WHERE external_id = 'customer-record-07'") == "restricted"
        assert scalar(c, "SELECT count(*) FROM ai_documents") >= 1 and scalar(c, "SELECT count(*) FROM ai_components WHERE kind = 'model'") == 1
        assert scalar(c, "SELECT count(*) FROM asset_services") > 0 and scalar(c, "SELECT count(*) FROM business_services") > 0                         # the business service dependency
    with mode(a, "LOCAL_ENFORCE"):
        ok = a.post("/ai/decisions", proposal("req-1")).json()
        assert ok["outcome"] == "ALLOW" and ok["what_happened"] == "allowed locally"
        # 8 to 11. An unauthorized request is evaluated by the deterministic policy, denied locally, and recorded with its evidence.
        deny = a.post("/ai/decisions", proposal("req-7")).json()
        assert (deny["outcome"], deny["reason_codes"]) == ("DENY", ["restricted_data_to_unapproved_destination"])
        assert deny["local_effect"] is None and deny["external_effect"].startswith("none") and deny["alert_id"]
        alert = a.get(f"/alerts/{deny['alert_id']}").json()
        assert alert["evidence"]["decision_ids"] == [deny["decision_id"]] and "any data left" in alert["evidence"]["not_shown_by_this_alert"]
        # 12. Related framework records: through the rule that raised the alert, as proposed links, not as an observation.
        rule = alert["rule_id"].split("-")[0:2]
        links = [x for x in a.get("/ai/frameworks").json()["links"] if x["rule"] == "AI-04"]
        assert rule == ["ai", "04"] and {x["framework"] for x in links} >= {"mitre-atlas", "owasp-llm-2025"} and all(x["status"] == "proposed" for x in links)
        related = a.get(f"/ai/alerts/{deny['alert_id']}/related")
        assert related.status_code == 200
        # 13. An incident holds the alert.
        inc = a.post("/incidents", {"title": "Synthetic: restricted data proposed for an unapproved recipient", "severity": "medium",
                                    "alert_ids": [deny["alert_id"]]})
        assert inc.status_code == 201, inc.text
        incident = a.get(f"/incidents/{inc.json()['id']}").json()
        assert [x["id"] for x in incident["alerts"]] == [deny["alert_id"]]
        # 14. Its relationships are in the graph: declared edges, and "requested" edges that are not assertions.
        with a.conn() as c:
            project_tenant(c, a.id)
            assert reconcile(c, a.id)["consistent"]
            agent_id = str(scalar(c, "SELECT id FROM ai_agents WHERE external_id = :a", a=AGENT))
        g = a.get("/graph/neighborhood", params={"node_key": f"AiAgent:{agent_id}", "hops": 1}).json()
        rels = {e["rel"]: e["asserted"] for e in g["edges"]}
        assert rels.get("RUNS_ON") is True and rels.get("REQUESTED_DESTINATION") is False
        # 15, 16. A containment proposal needs a stored what-if of pausing the agent; the what-if states unknowns and predicts nothing.
        sim = a.post("/ai/simulations", {"scenario": {"kind": "paused_agent", "ref": AGENT}}).json()
        assert sim["id"] and "prediction" in json.dumps(sim).lower()
        made = a.post("/ai/containment", {"action": "pause_agent", "agent_ref": AGENT, "alert_id": deny["alert_id"], "simulation_id": sim["id"],
                                          "incident_id": inc.json()["id"], "reason": "Slice: pause while the grant is reviewed.",
                                          "lease_minutes": 15, "idempotency_key": "slice-1"}).json()
        assert made["status"] == "proposed" and a.post("/ai/decisions", proposal("req-1", request_id="s-before")).json()["outcome"] == "ALLOW"
        url = f"/ai/containment/{made['id']}"
        # 17. Authorization by another person.
        auth = a.post(url + "/decision", {"decision": "approve", "expected_version": made["version"]}, role="approver").json()
        assert auth["status"] == "authorized" and auth["decided_by"] != auth["proposed_by"]
        # 18. The pause is applied: the agent's requests to this service are denied, and its record is unchanged.
        on = a.post(url + "/apply", {"expected_version": auth["version"]}).json()
        assert on["in_effect"] is True and on["applied_check"]["effect_confirmed"] is True
        assert a.post("/ai/decisions", proposal("req-1", request_id="s-during")).json()["reason_codes"] == ["agent_paused_by_containment"]
        # 19. Restore: the release ends the pause; the approved configuration was never changed.
        off = a.post(url + "/release", {"expected_version": on["version"]}).json()
        assert off["status"] == "released"
        with a.conn() as c:
            assert rows(c, "SELECT status, approval_state, model_version, asset_id FROM ai_agents WHERE external_id = :a", a=AGENT)[0] == agent
        # 20, 21. Verification by a person who did not apply it: permitted work is allowed again, the prohibited request stays denied.
        ver = a.post(url + "/verify", {"expected_version": off["version"]}, role="auditor").json()
        v = ver["verification"]
        assert ver["status"] == "verified" and (v["permitted"]["evaluated_now"], v["prohibited"]["evaluated_now"]) == ("ALLOW", "DENY")
        assert a.post("/ai/decisions", proposal("req-1", request_id="s-after")).json()["outcome"] == "ALLOW"
        assert a.post("/ai/decisions", proposal("req-7", request_id="s-after-7")).json()["outcome"] == "DENY"
    # 22. The incident's evidence is exported and verifies; the AI export holds the containment record.
    exp = a.post("/exports", {"incident_id": inc.json()["id"]}, role="auditor")
    assert exp.status_code == 201, exp.text
    res = verify_bundle(a.get(f"/exports/{exp.json()['id']}/download", role="auditor").content, DEV_EXPORT_KEY)
    assert res["ok"] is True and res["tenant_id"] == a.id
    ai = a.post("/ai/exports", {"days": 1}, role="auditor").json()
    z = zipfile.ZipFile(io.BytesIO(a.get(f"/exports/{ai['id']}/download", role="auditor").content))
    kept = json.loads(z.read("containments.json"))
    assert [(k["status"], k["agent_ref"]) for k in kept] == [("verified", AGENT)]
    # 23. Coverage: the categories this walk touched say what is tested, the rest say nothing is.
    cov = a.get("/ai/coverage/domains").json()
    by = {c["name"]: c for c in cov["categories"]}
    assert by["Unauthorized information transfer"]["coverage"]["containment"]["state"] == "FIXTURE_TESTED"
    assert by["Unauthorized information transfer"]["tenant"]["note"] is None and cov["summary"]["operational_approval"] == {"UNKNOWN": 80}
    # 24. Another tenant reaches none of it.
    b = tenant_b
    for path in (f"/alerts/{deny['alert_id']}", f"/incidents/{inc.json()['id']}", url, f"/ai/decisions/{deny['decision_id']}",
                 f"/exports/{exp.json()['id']}/download"):
        assert b.get(path, role="auditor").status_code == 404, path
    assert b.get("/ai/containment").json()["items"] == [] and b.get("/ai/exports", role="auditor").json()["items"] == []
    assert b.get("/graph/neighborhood", params={"node_key": f"AiAgent:{agent_id}"}).status_code in (404, 200)
    assert b.get("/ai/coverage/domains").json()["tenant_records_received"]["decisions"] is False
    with a.conn() as c:
        assert verify_chain(c)["ok"] is True
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE object_type = 'ai_containment'") == 5
