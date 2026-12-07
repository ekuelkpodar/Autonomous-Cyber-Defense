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
    assert len(by_id) == 11 and by_id["T1110"]["rules"] == ["auth-failure-burst"] and by_id["T1190"]["rules"] == []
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
    assert burst["techniques"][0]["mapping_basis"] == "rule author mapping, auth-failure-burst@2"
    assert "not a statement that a countermeasure is deployed" in burst["technique_note"]
    assert tenant_a.get(f"/alerts/{alerts['kev-finding']['id']}").json()["techniques"] == []     # no mapping is invented
    rule = next(r for r in tenant_a.get("/detection-rules").json()["items"] if r["id"] == "auth-failure-burst")
    assert rule["techniques"] == ["T1110"]
    # A mapped technique that is not in the loaded subset is shown as not loaded, never dropped.
    monkeypatch.setitem(attack.RULE_TECHNIQUES, "kev-finding", ("T9999",))
    with tenant_a.conn() as c:
        assert attack.for_rule(c, "kev-finding", "1") == [{
            "external_id": "T9999", "name": None, "countermeasures": [], "loaded": False,
            "mapping_basis": "rule author mapping, kev-finding@1"}]
    monkeypatch.undo()
    # Graph: alert -> technique <- countermeasures, in the public namespace; nothing for a tenant without alerts.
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
    assert tenant_b.get("/graph/nodes", params={"label": "Technique"}).json()["items"] == []
    assert tenant_b.get("/graph/nodes", params={"label": "Countermeasure"}).json()["items"] == []
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM quarantine WHERE kind LIKE 'feed:mitre%'") == []
