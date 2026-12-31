"""Exposure per service (038) and what an incident could reach (074): derived from declared records, with their limits stated."""
import json
import uuid

from packages.connectors.feeds import KevConnector, NvdConnector, sync_feed
from packages.core.db import scalar
from packages.risk import exposure
from tests.test_alias_suggest import _nvd


def _tenant(t):
    """A small declared network with known findings. Test-only vendor and product names: reference tables outlive a test.

    front rests on a-web, and through dependencies on a-auth (no fallback) and a-cache (declared fallback).
    """
    tag, n = "x" + uuid.uuid4().hex[:7], uuid.uuid4().int % 10**7
    kev, kev2, plain = (f"CVE-2094-{n:07d}{k}" for k in (1, 2, 3))
    with t.conn() as c:
        sync_feed(c, t.id, NvdConnector(raw=_nvd([(kev, f"acipv{tag}", f"web_{tag}"), (kev2, f"acipv{tag}", f"auth_{tag}"),
                                                  (plain, f"acipv{tag}", f"lib_{tag}")])))
        sync_feed(c, t.id, KevConnector(raw=json.dumps({"catalogVersion": f"test-{tag}", "dateReleased": "2026-01-01T00:00:00Z", "vulnerabilities": [
            {"cveID": cve, "dateAdded": "2026-01-01", "vendorProject": f"acipv{tag}", "product": "test"} for cve in (kev, kev2)]}).encode()))
    comp = lambda asset, product, version="1.0.0": {"asset": asset, "name": product, "vendor": f"acipv{tag}", "product": product, "version": version}  # noqa: E731
    r = t.post("/imports/assets", {
        "services": [{"external_id": "front", "name": "Front", "criticality": 5, "rto_minutes": 60, "rpo_minutes": 15},
                     {"external_id": "auth", "name": "Auth"}, {"external_id": "cache", "name": "Cache"}, {"external_id": "batch", "name": "Batch"}],
        "dependencies": [{"service": "front", "depends_on": "auth", "dependency_type": "runtime", "redundant": False},
                         {"service": "front", "depends_on": "cache", "dependency_type": "runtime", "redundant": True}],
        "assets": [{"external_id": "a-web", "name": "a-web", "asset_type": "server", "internet_exposed": True, "services": ["front"]},
                   {"external_id": "a-auth", "name": "a-auth", "asset_type": "server", "services": ["auth"]},
                   {"external_id": "a-cache", "name": "a-cache", "asset_type": "server", "services": ["cache"]},
                   {"external_id": "a-batch", "name": "a-batch", "asset_type": "server", "services": ["batch"]},
                   {"external_id": "a-lone", "name": "a-lone", "asset_type": "server"}],
        "components": [comp("a-web", f"web_{tag}"), comp("a-auth", f"auth_{tag}"), comp("a-cache", f"web_{tag}"),
                       comp("a-cache", f"auth_{tag}", "not a version"), comp("a-batch", f"lib_{tag}"), comp("a-lone", f"web_{tag}")]})
    assert r.status_code == 201, r.text
    t.drain()
    assets = {a["external_id"]: a["id"] for a in t.get("/assets", params={"limit": 100}).json()["items"]}
    alerts = {a["asset_id"]: a["id"] for a in t.get("/alerts", params={"limit": 100}).json()["items"] if a["rule_id"] == "kev-finding"}
    return {name: alerts[assets[name]] for name in ("a-web", "a-auth", "a-cache", "a-lone")}


def _audit_entries(t):
    with t.conn() as c:
        return scalar(c, "SELECT count(*) FROM audit_log")


def test_exposure_is_summed_per_service_with_direct_and_inherited_apart(tenant_a, tenant_b):
    _tenant(tenant_a)
    before = _audit_entries(tenant_a)
    r = tenant_a.get("/exposure/services", role="viewer")
    assert r.status_code == 200, r.text
    doc = r.json()
    got = {s["service"]["external_id"]: s for s in doc["services"]}
    assert [s["service"]["external_id"] for s in doc["services"]] == ["front", "auth", "cache", "batch"] and "not a ranking" in doc["order"]
    assert got["front"]["assets"] == {"direct": 1, "through_dependencies": 2}
    pick = lambda d: (d["open"], d["candidate"], d["kev_listed_open"], d["assets_with_open"], d["internet_exposed_assets_with_open"])  # noqa: E731
    assert pick(got["front"]["direct"]) == (1, 0, 1, 1, 1) and pick(got["front"]["through_dependencies"]) == (2, 1, 2, 2, 0)
    assert pick(got["auth"]["direct"]) == (1, 0, 1, 1, 0) and pick(got["auth"]["through_dependencies"]) == (0, 0, 0, 0, 0)
    assert pick(got["cache"]["direct"]) == (1, 1, 1, 1, 0) and pick(got["batch"]["direct"]) == (1, 0, 0, 1, 0)
    # An asset no service declares is in no row, and is not lost either.
    assert doc["not_in_any_service"]["assets"] == 1 and doc["not_in_any_service"]["open_findings"] == 1
    # The limits travel with the numbers.
    assert doc["complete"] is True and "not an observation" in doc["caution"] and "not a probability" in doc["definitions"]["highest_score"]
    assert doc["snapshot"]["sha256"] == tenant_a.get("/network/analysis").json()["snapshot"]["sha256"]
    # A read: nothing stored, nothing of another tenant.
    assert _audit_entries(tenant_a) == before
    other = tenant_b.get("/exposure/services").json()
    assert other["services"] == [] and other["complete"] is True and other["not_in_any_service"]["assets"] == 0


def test_the_highest_score_is_the_latest_heuristic_and_a_capped_read_sums_nothing(tenant_a, monkeypatch):
    found = [{"asset_id": "a", "status": "open", "kev_listed": False, "external_id": "V-1", "score": 41.5},
             {"asset_id": "a", "status": "open", "kev_listed": True, "external_id": "V-2", "score": None},
             {"asset_id": "b", "status": "candidate", "kev_listed": True, "external_id": "V-3", "score": 99}]
    t = exposure._tally(found, {"b"})
    # A candidate is never counted as exposure: not in the open count, the KEV count, the exposed assets or the highest score.
    assert (t["open"], t["candidate"], t["kev_listed_open"], t["internet_exposed_assets_with_open"]) == (2, 1, 1, 0)
    assert t["highest_score"] == {"value": 41.5, "vulnerability": "V-1"} and t["open_without_score"] == 1
    _tenant(tenant_a)
    monkeypatch.setattr(exposure, "FINDING_CAP", 3)
    doc = tenant_a.get("/exposure/services").json()
    assert doc["complete"] is None and doc["services"] == [] and "nothing was summarised" in doc["reason"]


def test_an_incidents_reach_follows_declared_dependencies_and_says_what_it_does_not_know(tenant_a, tenant_b):
    alert = _tenant(tenant_a)

    def reach(alert_ids):
        r = tenant_a.post("/incidents", {"title": "synthetic incident", "severity": "high", "alert_ids": alert_ids})
        assert r.status_code == 201, r.text
        out = tenant_a.get(f"/incidents/{r.json()['id']}/impact", role="viewer")
        assert out.status_code == 200, out.text
        return r.json()["id"], out.json()

    # The cache has a declared fallback: the front is listed, and marked as reached only through it.
    _, doc = reach([alert["a-cache"]])
    rows_ = [(s["service"]["external_id"], s["fewest_steps"], s["without_declared_fallback"], s["rests_on"]) for s in doc["services"]]
    assert rows_ == [("cache", 1, True, ["a-cache"]), ("front", 2, False, ["a-cache"])]
    assert doc["uncertainty"]["services_reached_only_through_a_declared_fallback"] == 1
    # Auth has none. An asset no service declares reaches nothing and is named as such.
    incident, doc = reach([alert["a-auth"], alert["a-lone"]])
    rows_ = [(s["service"]["external_id"], s["fewest_steps"], s["without_declared_fallback"]) for s in doc["services"]]
    assert rows_ == [("auth", 1, True), ("front", 2, True)]
    front = doc["services"][1]
    assert front["stated_objectives"] == {"rto_minutes": 60, "rpo_minutes": 15} and doc["services"][0]["stated_objectives"]["rto_minutes"] is None
    u = doc["uncertainty"]
    assert (u["alerts"], u["alerts_naming_no_asset"], u["named_assets_no_service_declares"], u["services_without_stated_objectives"]) == (
        2, 0, ["a-lone"], 1)
    assert "whether any named asset was compromised" in u["not_known"] and "any cost" in u["not_known"]
    assert "could be affected" in doc["wording"] and "does not confirm" in doc["caution"] and doc["complete"] is True
    assert sorted(a["external_id"] for a in doc["named_assets"]) == ["a-auth", "a-lone"]
    # No alert, no reach; and it is said to rest on no alert rather than shown as "nothing affected".
    _, doc = reach([])
    assert doc["services"] == [] and doc["uncertainty"]["alerts"] == 0 and doc["named_assets"] == []
    # Another tenant's incident is not found.
    assert tenant_b.get(f"/incidents/{incident}/impact").status_code == 404
    assert tenant_a.get(f"/incidents/{uuid.uuid4()}/impact").status_code == 404
