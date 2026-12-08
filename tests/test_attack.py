"""ATT&CK techniques and D3FEND countermeasures: provenance, subset loading, alert context, graph."""
import json
from pathlib import Path

import pytest

from packages.connectors.base import RecordRejected
from packages.connectors.feeds import get_connector, sync_feed
from packages.connectors.mitre import AttackConnector, D3fendConnector
from packages.core.db import one, rows
from packages.core.hashing import sha256_bytes
from packages.detection import attack

ROOT = Path(__file__).resolve().parents[1]


def load(t):
    with t.conn() as c:
        return [sync_feed(c, t.id, get_connector(cid)) for cid in ("mitre-attack", "mitre-d3fend")]


def test_snapshots_match_their_recorded_hashes_and_are_labelled_subsets():
    for name in ("attack", "d3fend"):
        meta = json.loads((ROOT / f"fixtures/public/{name}/SNAPSHOT.json").read_text())
        assert sha256_bytes((ROOT / f"fixtures/public/{name}" / meta["file"]).read_bytes()) == meta["sha256"]
        assert meta["note"].startswith("SUBSET") and meta["classification"] == "public" and "MITRE" in meta["license"]
        assert meta["source_url"].startswith(("https://attack-taxii.mitre.org/", "https://d3fend.mitre.org/"))


def test_attack_and_d3fend_records_are_validated():
    a = AttackConnector()
    objs = a.doc()["objects"]
    recs = [a.normalize(o) for o in objs]
    assert len(recs) == 11 and a.dataset_meta()["dataset_version"] == "20.1"
    brute = next(r for r in recs if r["external_id"] == "T1110")
    assert brute["name"] == "Brute Force" and json.loads(brute["tactics"]) == ["credential-access"]
    assert brute["url"] == "https://attack.mitre.org/techniques/T1110" and brute["is_subtechnique"] is False
    sub = next(r for r in recs if r["external_id"] == "T1110.003")
    assert sub["is_subtechnique"] and sub["parent_external_id"] == "T1110"
    good = objs[0]
    bad_ref = [{"source_name": "mitre-attack", "external_id": "T1078", "url": "https://evil.example/T1078"}]
    for bad in ({**good, "type": "malware"}, {**good, "revoked": True}, {**good, "x_mitre_deprecated": True},
                {**good, "external_references": []}, {**good, "external_references": bad_ref},
                {**good, "external_references": [{"source_name": "mitre-attack", "external_id": "T1; DROP"}]},
                {**good, "modified": "yesterday"}, "text", None):
        with pytest.raises(RecordRejected):
            a.normalize(bad)
    d = D3fendConnector()
    maps = [d.normalize(m) for m in d.doc()["mappings"]]
    assert len(maps) == 206 and d.dataset_meta()["dataset_version"] == "1.6.0"
    ok = d.doc()["mappings"][0]
    for bad in ({**ok, "attack_id": "X1"}, {**ok, "d3fend_id": "MFA"}, {**ok, "d3fend_label": ""},
                {**ok, "d3fend_iri": "http://evil.example/#x"}, []):
        with pytest.raises(RecordRejected):
            d.normalize(bad)


def test_techniques_load_idempotently_and_explain_alerts(tenant_a, tenant_b, monkeypatch):
    tenant_a.seed()
    tenant_b.seed(events=False)
    first = load(tenant_a)
    assert {r["status"] for r in first} <= {"loaded", "unchanged"} and [r["status"] for r in load(tenant_a)] == ["unchanged"] * 2
    with tenant_a.conn() as c:
        assert one(c, "SELECT count(*) AS n FROM techniques")["n"] == 11
        assert one(c, "SELECT count(*) AS n FROM technique_countermeasures")["n"] == 206
        ds = one(c, """SELECT d.source_id, d.dataset_version, d.sha256 FROM techniques t
                       JOIN reference_datasets d ON d.id = t.dataset_id WHERE t.external_id = 'T1110'""")
        assert (ds["source_id"], ds["dataset_version"]) == ("mitre-attack", "20.1")
    listing = tenant_a.get("/techniques", role="viewer").json()
    by_id = {t["external_id"]: t for t in listing["items"]}
    assert len(by_id) == 11 and by_id["T1110"]["rules"] == ["auth-failure-burst"] and by_id["T1190"]["rules"] == ["kev-finding"]
    assert by_id["T1110"]["countermeasures"] > 5 and "Only a subset" in listing["note"]
    t = tenant_a.get("/techniques/T1110").json()
    assert t["source_id"] == "mitre-attack" and t["attack_version"] == "20.1"
    assert len(t["countermeasures"]) == by_id["T1110"]["countermeasures"]
    cm = t["countermeasures"][0]
    assert cm["external_id"].startswith("D3-") and cm["via"][0]["defensive_artifact"]
    assert tenant_a.get("/techniques/T9999").status_code == 404
    assert tenant_a.get("/techniques/' OR 1=1 --").status_code == 404
    # Alerts carry the rule author's mapping, clearly separated from what was observed.
    alerts = {a["rule_id"]: a for a in tenant_a.get("/alerts").json()["items"]}
    burst = tenant_a.get(f"/alerts/{alerts['auth-failure-burst']['id']}").json()
    assert [(x["external_id"], x["name"], x["loaded"]) for x in burst["techniques"]] == [("T1110", "Brute Force", True)]
    assert burst["techniques"][0]["mapping_basis"] == "rule author mapping 2, auth-failure-burst@2"
    assert "not a statement that a countermeasure is deployed" in burst["technique_note"]
    # An exposure rule is mapped too, and says that it describes an exposure and not observed behaviour.
    kev = tenant_a.get(f"/alerts/{alerts['kev-finding']['id']}").json()
    assert [x["external_id"] for x in kev["techniques"]] == ["T1190"]
    assert "nothing was seen being exploited" in kev["technique_mapping_note"] == kev["techniques"][0]["mapping_note"]
    assert "does not check reachability" in kev["technique_mapping_note"]
    rules = {r["id"]: r for r in tenant_a.get("/detection-rules").json()["items"]}
    assert rules["auth-failure-burst"]["techniques"] == ["T1110"] and rules["kev-finding"]["techniques"] == ["T1190"]
    # Where a pattern does not resemble a technique, none is invented, and the reason is given.
    assert rules["control-drift-reported"]["techniques"] == [] and "Deliberately not mapped" in rules["control-drift-reported"]["technique_note"]
    with tenant_a.conn() as c:
        assert attack.for_rule(c, "control-drift-reported", "1") == []
    assert all(r["technique_note"] for r in rules.values())
    # A mapped technique that is not in the loaded subset is shown as not loaded, never dropped.
    monkeypatch.setitem(attack.RULE_TECHNIQUES, "kev-finding", ("T9999",))
    with tenant_a.conn() as c:
        assert attack.for_rule(c, "kev-finding", "1") == [{
            "external_id": "T9999", "name": None, "countermeasures": [], "loaded": False,
            "mapping_basis": "rule author mapping 2, kev-finding@1",
            "mapping_note": attack.RULE_TECHNIQUE_NOTES["kev-finding"]}]
    monkeypatch.undo()
    # Graph: alert -> technique <- countermeasures, in the public namespace, only for the techniques a tenant's alerts map to.
    with tenant_a.conn() as c:
        from packages.graph.projection import project_tenant
        project_tenant(c, tenant_a.id)
    with tenant_b.conn() as c:
        project_tenant(c, tenant_b.id)
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Alert:{burst['id']}", "hops": 2, "limit": 300}).json()
    rels = [(e["src_key"].split(":")[0], e["rel"], e["dst_key"]) for e in g["edges"]]
    assert ("Alert", "INDICATES", "Technique:T1110") in rels
    assert sum(1 for r in rels if r[1] == "COUNTERS") == by_id["T1110"]["countermeasures"]
    tech = next(n for n in g["nodes"] if n["node_key"] == "Technique:T1110")
    assert tech["namespace"] == "public" and tech["data_label"] == "public" and tech["props"]["dataset_version"] == "20.1"
    # The other tenant has no failed sign-ins, only a known-exploited finding: it gets that rule's technique and nothing else.
    assert [n["node_key"] for n in tenant_b.get("/graph/nodes", params={"label": "Technique"}).json()["items"]] == ["Technique:T1190"]
    assert len(tenant_b.get("/graph/nodes", params={"label": "Countermeasure", "limit": 200}).json()["items"]) == by_id["T1190"]["countermeasures"]
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM quarantine WHERE kind LIKE 'feed:mitre%'") == []


def test_controls_linked_to_countermeasures_show_status_and_never_claim_deployment(tenant_a, tenant_b):
    from tests.test_compliance import evidence, setup, submit
    tenant_a.seed()
    tenant_b.seed()
    with tenant_a.conn() as c:
        for cid in ("mitre-attack", "mitre-d3fend"):
            sync_feed(c, tenant_a.id, get_connector(cid))
        from packages.graph.projection import project_tenant
        project_tenant(c, tenant_a.id)                    # the API queues this after a feed sync; here it is called directly
    controls, controls_b = setup(tenant_a), setup(tenant_b)
    ctl = controls["SB-02"]
    listed = tenant_a.get("/countermeasures").json()
    assert len(listed["items"]) == 40 and "subset" in listed["note"]
    t1110 = tenant_a.get("/techniques/T1110").json()
    cm = t1110["countermeasures"][0]["external_id"]
    assert all(c["linked_controls"] == [] for c in t1110["countermeasures"])            # nothing linked: an empty list, not a verdict
    url = f"/controls/{ctl['id']}/countermeasures"
    assert tenant_a.post(url, {"countermeasure": cm}, role="viewer").status_code == 403
    assert tenant_a.post(url, {"countermeasure": "D3-NOT-LOADED"}).status_code == 404
    assert tenant_a.post(url, {"countermeasure": "'; DROP TABLE controls; --"}).status_code == 422
    assert tenant_b.post(url, {"countermeasure": cm}).status_code == 404                # another tenant's control
    link = tenant_a.post(url, {"countermeasure": cm, "note": "Synthetic: this control is our implementation of it."})
    assert link.status_code == 201, link.text
    link = link.json()
    assert tenant_a.post(url, {"countermeasure": cm}).status_code == 409                # one live link per pair
    detail = tenant_a.get(f"/controls/{ctl['id']}").json()
    assert [(x["external_id"], x["review_status"]) for x in detail["countermeasures"]] == [(cm, "pending")]
    assert "does not show that the countermeasure is in place" in detail["countermeasure_note"]
    # Until a second person accepts it, the link is shown nowhere else and not in the graph.
    tenant_a.drain()
    linked = lambda: {c["external_id"]: c["linked_controls"] for c in tenant_a.get("/techniques/T1110").json()["countermeasures"]}  # noqa: E731
    assert linked()[cm] == []
    review = f"/control-countermeasures/{link['id']}/review"
    assert tenant_a.post(review, {"decision": "accept"}).status_code == 403             # an analyst cannot review
    own = tenant_a.post(f"/controls/{controls['SB-04']['id']}/countermeasures", {"countermeasure": cm}, role="tenant_admin").json()
    refused = tenant_a.post(f"/control-countermeasures/{own['id']}/review", {"decision": "accept"}, role="tenant_admin")
    assert refused.status_code == 409 and refused.json()["outcome"] == "self_review_refused"
    assert tenant_b.post(review, {"decision": "accept"}, role="approver").status_code == 404
    assert tenant_a.post(review, {"decision": "accept"}, role="approver").json()["outcome"] == "accepted"
    tenant_a.drain()
    # The countermeasure now lists the control with its derived status. No evidence yet: not assessed.
    got = linked()[cm]
    assert [(x["control_ref"], x["status"]) for x in got] == [("SB-02", "not_assessed")]
    assert all(v == [] for k, v in linked().items() if k != cm)
    # The alert that maps to the technique shows the same, next to the published countermeasure.
    alerts = {a["rule_id"]: a for a in tenant_a.get("/alerts").json()["items"]}
    burst = tenant_a.get(f"/alerts/{alerts['auth-failure-burst']['id']}").json()
    on_alert = {c["external_id"]: c["linked_controls"] for c in burst["techniques"][0]["countermeasures"]}
    assert [(x["control_ref"], x["status"]) for x in on_alert[cm]] == [("SB-02", "not_assessed")]
    assert "not a statement that a countermeasure is deployed" in burst["technique_note"]
    # Accepted evidence changes the control's status, and the link shows that status; nothing is stored on the link.
    submit(tenant_a, ctl, evidence(tenant_a, "synthetic sign-in policy export"))
    tenant_a.drain()
    assert [(x["control_ref"], x["status"]) for x in linked()[cm]] == [("SB-02", "pass")]
    with tenant_a.conn() as c:
        cols = {r["column_name"] for r in rows(c, "SELECT column_name FROM information_schema.columns WHERE table_name = 'control_countermeasures'")}
    assert "status" not in cols and "deployed" not in cols
    # Graph: Control -IMPLEMENTS-> Countermeasure, and the scoped projection left nothing for a whole run to do.
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Control:{ctl['id']}", "hops": 1}).json()
    assert ("IMPLEMENTS", f"Countermeasure:{cm}") in {(e["rel"], e["dst_key"]) for e in g["edges"]}
    state = tenant_a.get("/graph/reconcile").json()
    assert state["consistent"] is True, state
    # The other tenant has the same catalogue and sees none of this.
    assert tenant_b.get(f"/controls/{controls_b['SB-02']['id']}").json()["countermeasures"] == []
    with tenant_b.conn() as c:
        sync_ok = rows(c, "SELECT 1 FROM control_countermeasures")
    assert sync_ok == [] and all(c["linked_controls"] == [] for c in tenant_b.get("/techniques/T1110").json()["countermeasures"])
    # A wrong link can be taken back; the relationship leaves the graph, and it can be proposed again.
    assert tenant_a.post(f"/control-countermeasures/{link['id']}/withdraw", role="viewer").status_code == 403
    assert tenant_a.post(f"/control-countermeasures/{link['id']}/withdraw").json()["review_status"] == "withdrawn"
    assert tenant_a.post(f"/control-countermeasures/{link['id']}/withdraw").status_code == 409
    tenant_a.drain()
    assert linked()[cm] == [] and tenant_a.get(f"/controls/{ctl['id']}").json()["countermeasures"] == []
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"Control:{ctl['id']}", "hops": 1}).json()
    assert "IMPLEMENTS" not in {e["rel"] for e in g["edges"]} and tenant_a.get("/graph/reconcile").json()["consistent"] is True
    assert tenant_a.post(url, {"countermeasure": cm}).status_code == 201
