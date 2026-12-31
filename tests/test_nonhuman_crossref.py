"""Non-human identities with their stated owners (044), and alerts on one asset from different origins (022)."""
import json

from packages.detection import crossref
from packages.detection.rules import RULES
from packages.risk import nonhuman
from tests.test_ai_governance import seed
from tests.test_document_properties import MAP
from tests.test_document_properties import F as FIX
from tests.test_exposure import _audit_entries


def test_non_human_identities_are_listed_with_the_owner_each_record_states(tenant_a, tenant_b):
    tenant_a.seed()
    r = tenant_a.post("/imports/assets", {"identities": [
        {"external_id": "svc-owned", "principal_type": "service", "display_name": "owned service", "owner": "  platform-team ", "authorized_assets": ["demo-web-01"]},
        {"external_id": "agent-unowned", "principal_type": "agent", "owner": "   "},
        {"external_id": "person", "principal_type": "human", "owner": "hr"}]})
    assert r.status_code == 201, r.text
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/identities/non-human", role="viewer")
    assert doc.status_code == 200, doc.text
    doc = doc.json()
    ids = {i["external_id"]: i for i in doc["inventory_identities"]["items"]}
    assert "person" not in ids and "id-alex-analyst" not in ids                       # people are not in this inventory
    assert ids["svc-owned"]["owner"] == "platform-team" and ids["svc-owned"]["authorized_assets"] == 1
    assert ids["agent-unowned"]["owner"] is None and ids["id-svc-portal"]["owner"] is None and ids["id-svc-portal"]["authorized_assets"] == 2
    s = doc["inventory_identities"]
    assert (s["total"], s["owner_stated"], s["no_owner_stated"], s["complete"]) == (3, 1, 2, True)
    assert "not checked against a directory" in doc["caution"]
    assert _audit_entries(tenant_a) == before
    other = tenant_b.get("/identities/non-human").json()
    assert other["inventory_identities"]["total"] == 0 and other["ai_agents"]["total"] == 0 and other["machine_credentials"]["total"] == 0
    # A later import that states the owner fills it in; the identity is the same record.
    tenant_a.post("/imports/assets", {"identities": [{"external_id": "agent-unowned", "principal_type": "agent", "owner": "ml-team"}]})
    again = tenant_a.get("/identities/non-human").json()["inventory_identities"]
    assert (again["total"], again["owner_stated"]) == (3, 2)


def test_ai_agents_and_machine_credentials_are_in_the_same_inventory(tenant_a, monkeypatch):
    seed(tenant_a)
    doc = tenant_a.get("/identities/non-human").json()
    agents = doc["ai_agents"]
    assert agents["complete"] is True and agents["total"] >= 1 and agents["owner_stated"] + agents["no_owner_stated"] == agents["total"]
    assert all(set(a) == {"id", "external_id", "name", "status", "approval_state", "environment", "identity", "owner"} for a in agents["items"])
    # Nothing of a credential but its name, kind and who registered it: never a key.
    assert "public_key" not in json.dumps(doc) and "key_sha256" not in json.dumps(doc)
    monkeypatch.setattr(nonhuman, "ROW_CAP", 0)
    capped = tenant_a.get("/identities/non-human").json()
    assert capped["ai_agents"]["complete"] is None and capped["ai_agents"]["items"] == [] and "none is listed" in capped["ai_agents"]["reason"]


def test_alerts_on_one_asset_from_different_origins_are_put_side_by_side_and_nothing_is_written(tenant_a, tenant_b):
    tenant_a.seed()
    for fmt, name in (("suricata-eve", "suricata_eve.json"), ("wazuh-alerts", "wazuh_alerts.json")):
        got = tenant_a.post("/imports/telemetry", {"format": fmt, "content": (FIX / "telemetry" / name).read_text(), "asset_map": MAP, "classification": "synthetic"})
        assert got.status_code == 201, got.text
    tenant_a.drain()
    before = _audit_entries(tenant_a)
    r = tenant_a.get("/alerts/cross-source", role="viewer")
    assert r.status_code == 200, r.text
    doc = r.json()
    got = {g["asset"]["external_id"]: g for g in doc["groups"]}
    assert set(got) == {"demo-web-01", "demo-workstation-01"} and doc["complete"] is True and doc["alerts_read"] == 5
    # A sensor's alert and an inventory finding on the same server: two origins, and no time to compare, which is said.
    web = got["demo-web-01"]
    assert web["origins"] == ["inventory finding", "suricata-eve"] and web["time"] == {
        "alerts_with_a_window": 1, "alerts_without_a_window": 1, "different_origins_within_hours": None}
    by_rule = {a["rule_id"]: a for a in web["alerts"]}
    assert by_rule["kev-finding"]["origin_from"].startswith("what the rule reads") and by_rule["sensor-high-severity"]["origin_from"].startswith("sources of")
    # Each alert comes with what it was stored with, so the grouping can be checked.
    assert by_rule["sensor-high-severity"]["evidence"]["source"] == "suricata-eve" and by_rule["kev-finding"]["reasons"]
    # Two bursts of failures three weeks apart, reported by two sources: grouped, and said to be far apart.
    desk = got["demo-workstation-01"]
    assert desk["origins"] == ["synthetic-fixture", "wazuh-alerts"] and desk["time"]["different_origins_within_hours"] is False
    with tenant_a.conn() as c:
        wide = {g["asset"]["external_id"]: g for g in crossref.groups(c, hours=24 * 60)["groups"]}
    assert wide["demo-workstation-01"]["time"]["different_origins_within_hours"] is True
    # The drift alert stands alone on its asset and is in no group. The wording never calls a group an attack.
    assert "demo-idp-01" not in got and "inferred relation" in doc["caution"] and "attack" not in json.dumps(doc).lower().replace("mitre-attack", "")
    assert _audit_entries(tenant_a) == before and tenant_b.get("/alerts/cross-source").json()["groups"] == []
    # A person opens an incident from one group: the group names it. A closed alert leaves its group.
    inc = tenant_a.post("/incidents", {"title": "synthetic cross-origin", "severity": "high", "alert_ids": [a["id"] for a in web["alerts"]]}).json()["id"]
    after = {g["asset"]["external_id"]: g for g in tenant_a.get("/alerts/cross-source").json()["groups"]}
    assert after["demo-web-01"]["incidents"] == [inc] and after["demo-workstation-01"]["incidents"] == []
    closed = tenant_a.client.patch(f"/api/v1/alerts/{by_rule['kev-finding']['id']}", headers=tenant_a.h("analyst"),
                                   json={"status": "closed", "disposition": "benign", "disposition_note": "synthetic test"})
    assert closed.status_code == 200, closed.text
    assert "demo-web-01" not in {g["asset"]["external_id"] for g in tenant_a.get("/alerts/cross-source").json()["groups"]}
    assert tenant_a.get("/alerts/cross-source", params={"hours": 0}).status_code == 422
    assert tenant_a.get("/alerts/cross-source", params={"hours": 169}).status_code == 422


def test_a_capped_read_forms_no_group_and_every_rule_has_a_stated_origin(tenant_a, monkeypatch):
    assert {r.id for r in RULES} <= set(crossref.RULE_READS)
    tenant_a.seed()
    monkeypatch.setattr(crossref, "ALERT_CAP", 2)
    doc = tenant_a.get("/alerts/cross-source").json()
    assert doc["complete"] is None and doc["groups"] == [] and "no group was formed" in doc["reason"]
