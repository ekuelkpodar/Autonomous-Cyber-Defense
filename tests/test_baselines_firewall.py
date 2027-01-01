"""Component drift against an approved baseline (025) and firewall rule exports against an approved export (017)."""
import json

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.core.db import rows
from packages.risk import baselines, firewall
from tests.test_exposure import _audit_entries


def _sbom(t, asset, components):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:generic/synthetic/{n}@{v}"} for n, v in components]}
    r = t.client.post(f"/api/v1/imports/sbom?asset={asset}", headers=t.h("analyst"), content=json.dumps(doc))
    assert r.status_code == 201, r.text


def _asset(t, external_id):
    with t.conn() as c:
        return str(rows(c, "SELECT id FROM assets WHERE external_id = :e", e=external_id)[0]["id"])


def _drift(t):
    return {i["asset"]["external_id"]: i for i in t.get("/baselines/drift").json()["items"]}


def test_drift_is_the_difference_between_the_inventory_now_and_the_newest_approved_baseline(tenant_a, tenant_b):
    tenant_a.seed()
    _sbom(tenant_a, "demo-idp-01", [("synth-alpha", "1.0"), ("synth-beta", "2.0"), ("synth-gamma", "3.0")])
    idp = _asset(tenant_a, "demo-idp-01")
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/baselines/drift", role="viewer").json()
    assert doc["complete"] is True and doc["totals"]["matches_baseline"] == 0 and doc["totals"]["no_baseline"] == doc["totals"]["assets"] >= 1
    assert _audit_entries(tenant_a) == before and "not a finding" in doc["caution"]
    assert tenant_a.post("/baselines", {"asset_id": idp}, role="analyst").status_code == 403
    made = tenant_a.post("/baselines", {"asset_id": idp, "note": "synthetic approval"}, role="approver")
    assert made.status_code == 201 and made.json()["component_count"] >= 3, made.text
    assert _drift(tenant_a)["demo-idp-01"]["state"] == "matches_baseline"
    # A later SBOM of the asset: one version moves, one component goes, one arrives.
    _sbom(tenant_a, "demo-idp-01", [("synth-alpha", "1.1"), ("synth-beta", "2.0"), ("synth-delta", "4.0")])
    got = _drift(tenant_a)["demo-idp-01"]
    assert got["state"] == "drifted" and got["differences"]["counts"] == {"added": 1, "removed": 1, "version_changed": 1}
    assert got["differences"]["version_changed"] == [{"component": "synth-alpha", "baseline": "1.0", "now": "1.1"}]
    assert got["differences"]["added"][0]["component"] == "synth-delta" and got["differences"]["removed"][0]["component"] == "synth-gamma"
    assert tenant_a.get("/baselines/drift").json()["items"][0]["asset"]["external_id"] == "demo-idp-01"      # drifted first
    # Approving again makes what is stated now the baseline; the earlier baseline stays on record.
    assert tenant_a.post("/baselines", {"asset_id": idp}, role="tenant_admin").status_code == 201
    assert _drift(tenant_a)["demo-idp-01"]["state"] == "matches_baseline"
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM asset_baselines")) == 2
    assert tenant_b.post("/baselines", {"asset_id": idp}, role="approver").status_code == 404
    assert tenant_b.get("/baselines/drift").json()["items"] == []
    for statement in ("UPDATE asset_baselines SET note = 'x'", "DELETE FROM asset_baselines"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_baseline_needs_components_and_a_capped_read_judges_nothing(tenant_a, monkeypatch):
    tenant_a.seed()
    with tenant_a.conn() as c:
        bare = [str(r["id"]) for r in rows(c, """SELECT a.id FROM assets a WHERE NOT EXISTS
                                                 (SELECT 1 FROM software_components s WHERE s.asset_id = a.id) LIMIT 1""")]
    if bare:
        r = tenant_a.post("/baselines", {"asset_id": bare[0]}, role="approver")
        assert r.status_code == 409 and r.json()["error"]["code"] == "no_components"
    _sbom(tenant_a, "demo-idp-01", [("synth-alpha", "1.0"), ("synth-beta", "2.0")])
    monkeypatch.setattr(baselines, "COMPONENTS_PER_ASSET", 1)
    assert _drift(tenant_a)["demo-idp-01"]["state"] == "not_compared"
    assert tenant_a.post("/baselines", {"asset_id": _asset(tenant_a, "demo-idp-01")}, role="approver").status_code == 409
    monkeypatch.setattr(baselines, "ASSET_CAP", 0)
    capped = tenant_a.get("/baselines/drift").json()
    assert capped["complete"] is None and capped["items"] == []


# ---- firewall -------------------------------------------------------------------------------
def _rule(i, **over):
    return {"id": i, "action": "allow", "source": "192.0.2.0/24", "destination": "198.51.100.10", "protocol": "tcp", "port": "443", **over}


def _doc(rules, **over):
    return json.dumps({"format": firewall.FORMAT, "synthetic": True, "rules": rules, **over})


def test_the_newest_rule_export_is_compared_with_the_newest_approved_one(tenant_a, tenant_b):
    tenant_a.seed()
    web = _asset(tenant_a, "demo-web-01")
    send = lambda rules, role="analyst", t=tenant_a: t.post("/firewall/exports", {"asset_id": web, "document": _doc(rules)}, role=role)  # noqa: E731
    assert tenant_a.get("/firewall/assets").json()["items"] == []
    assert send([_rule("r1")], role="viewer").status_code == 403
    first = send([_rule("r1", comment="MUST-NOT-BE-STORED"), _rule("r2", action="deny", port="22"), _rule("r3", port="53", protocol="udp")])
    assert first.status_code == 201 and first.json()["rule_count"] == 3 and first.json()["approved"] is False, first.text
    with tenant_a.conn() as c:
        assert "MUST-NOT-BE-STORED" not in json.dumps([dict(r) for r in rows(c, "SELECT rules FROM firewall_exports")], default=str)
    one = tenant_a.get("/firewall/assets", role="viewer").json()
    assert one["items"][0]["state"] == "no_approved_export" and "does not show what the device enforces" in one["caution"]
    export = first.json()["id"]
    # The person who imported it cannot approve it; an analyst has no approval permission at all.
    assert tenant_a.post(f"/firewall/exports/{export}/approve", {}, role="analyst").status_code == 403
    own = tenant_a.post("/firewall/exports", {"asset_id": web, "document": _doc([_rule("r1")])}, role="tenant_admin").json()["id"]
    self_review = tenant_a.post(f"/firewall/exports/{own}/approve", {}, role="tenant_admin")
    assert self_review.status_code == 403 and self_review.json()["error"]["code"] == "self_review"
    ok = tenant_a.post(f"/firewall/exports/{export}/approve", {}, role="approver")
    assert ok.status_code == 201 and "nothing was sent" in ok.json()["effect"], ok.text
    assert tenant_a.post(f"/firewall/exports/{export}/approve", {}, role="approver").status_code == 409
    assert tenant_b.post(f"/firewall/exports/{export}/approve", {}, role="approver").status_code == 404
    # The newest export (the admin's, one rule) now differs from the approved one.
    got = tenant_a.get("/firewall/assets").json()["items"][0]
    assert got["state"] == "differs_from_approved" and got["differences"]["counts"] == {"added": 0, "removed": 2, "changed": 0}
    # Same rules again: same as approved. Then a changed field, a new rule and another order.
    assert send([_rule("r1"), _rule("r2", action="deny", port="22"), _rule("r3", port="53", protocol="udp")]).status_code == 201
    assert tenant_a.get("/firewall/assets").json()["items"][0]["state"] == "same_rules_as_approved"
    assert send([_rule("r2", action="allow", port="22"), _rule("r1"), _rule("r4", port="8443"), _rule("r3", port="53", protocol="udp", enabled=False)]).status_code == 201
    d = tenant_a.get("/firewall/assets").json()["items"][0]["differences"]
    assert d["counts"] == {"added": 1, "removed": 0, "changed": 2} and d["order_of_shared_rules_differs"] is True
    assert {c["id"]: c["fields"] for c in d["changed"]} == {"r2": ["action"], "r3": ["enabled"]} and d["added"][0]["id"] == "r4"
    assert tenant_b.get("/firewall/assets").json()["items"] == []
    assert tenant_b.post("/firewall/exports", {"asset_id": web, "document": _doc([_rule("r1")])}).status_code == 404
    for statement in ("UPDATE firewall_exports SET rule_count = 0", "DELETE FROM firewall_exports", "DELETE FROM firewall_approvals",
                      "UPDATE firewall_approvals SET approved_by = approved_by"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_rule_list_that_cannot_be_read_is_refused_whole(tenant_a, monkeypatch):
    tenant_a.seed()
    web = _asset(tenant_a, "demo-web-01")
    bad = ["not json", "[]", json.dumps({"format": "other", "rules": []}), json.dumps({"format": firewall.FORMAT, "rules": {}}),
           _doc(["x"]), _doc([_rule("")]), _doc([_rule("r1", action="permit")]), _doc([_rule("r1", port=443)]), _doc([_rule("r1", enabled="yes")]),
           _doc([_rule("r1"), _rule("r1")]), _doc([_rule("r1", source="x" * 201)]), _doc([{"id": "r1", "action": "allow"}])]
    for document in bad:
        r = tenant_a.post("/firewall/exports", {"asset_id": web, "document": document})
        assert r.status_code == 422, (document[:60], r.text)
    monkeypatch.setattr(firewall, "MAX_RULES", 1)
    r = tenant_a.post("/firewall/exports", {"asset_id": web, "document": _doc([_rule("r1"), _rule("r2")])})
    assert r.status_code == 422 and r.json()["error"]["code"] == "too_many_rules"
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM firewall_exports") == []
    assert tenant_a.post("/firewall/exports", {"asset_id": web, "document": _doc([])}).status_code == 201      # an empty list is a list
    monkeypatch.setattr(firewall, "ASSET_CAP", 0)
    assert tenant_a.get("/firewall/assets").json()["complete"] is None
