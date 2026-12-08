"""Recorded what-if simulations (M4.1): a seeded random-outage model over the dependency snapshot."""
import json
from pathlib import Path

import pytest

from apps.api.routes import simulation as simulation_routes
from packages.core.db import scalar
from packages.network_science.snapshot import Snapshot
from packages.simulation import outage

ROOT = Path(__file__).resolve().parents[1]


def chain() -> Snapshot:
    """portal relies on identity (redundant) and on web; identity relies on idp; reports relies on portal."""
    s = Snapshot()
    for a in ("web", "idp"):
        s.add_node(a, kind="asset")
    s.add_edge("portal", "web", "supported_by")
    s.add_edge("identity", "idp", "supported_by")
    s.add_edge("portal", "identity", redundant=True)
    s.add_edge("reports", "portal")
    return s


def by_id(out: dict) -> dict:
    return {r["id"]: r for r in out["services"]}


def test_propagation_follows_hard_edges_and_degrades_through_redundant_ones():
    s = chain()
    always = outage.run(s, trials=50, seed=1, asset_failure_probability=0.0, fixed_failures=["idp"])
    r = by_id(always)
    assert r["identity"]["p_down"] == 1.0 and r["portal"]["p_down"] == 0.0 and r["portal"]["p_degraded"] == 1.0
    assert r["reports"]["p_degraded"] == 1.0                              # degraded passes on to whatever relies on it
    assert always["services_down"] == {"mean": 1.0, "p50": 1, "p95": 1, "max": 1, "trials_with_none_down": 0}
    strict = by_id(outage.run(s, trials=50, seed=1, asset_failure_probability=0.0, fixed_failures=["idp"], honor_redundancy=False))
    assert strict["portal"]["p_down"] == 1.0 and strict["reports"]["p_down"] == 1.0 and strict["portal"]["p_degraded"] == 0.0
    web = by_id(outage.run(s, trials=50, seed=1, asset_failure_probability=0.0, fixed_failures=["web"]))
    assert web["portal"]["p_down"] == 1.0 and web["reports"]["p_down"] == 1.0 and web["identity"]["p_down"] == 0.0
    quiet = outage.run(s, trials=50, seed=1, asset_failure_probability=0.0)
    assert all(r["down_trials"] == 0 and r["degraded_trials"] == 0 for r in quiet["services"]) and quiet["services_down"]["trials_with_none_down"] == 50
    ring = Snapshot()
    for a, b in (("a", "b"), ("b", "c"), ("c", "a")):
        ring.add_edge(a, b)
    assert all(r["p_down"] == 1.0 for r in outage.run(ring, trials=5, seed=0, asset_failure_probability=0.0, fixed_failures=["b"])["services"])


def test_same_seed_and_network_give_the_same_result_and_the_estimate_brackets_the_exact_answer():
    s = Snapshot()
    for a in ("a1", "a2"):
        s.add_node(a, kind="asset")
        s.add_edge("svc", a, "supported_by")
    p, trials = 0.2, 4000
    one = outage.run(s, trials=trials, seed=42, asset_failure_probability=p)
    again = outage.run(s, trials=trials, seed=42, asset_failure_probability=p)
    other = outage.run(s, trials=trials, seed=43, asset_failure_probability=p)
    assert one == again and one["services"][0]["down_trials"] != other["services"][0]["down_trials"]
    exact = 1 - (1 - p) ** 2                                              # down when either asset is down: 0.36
    for out in (one, other):
        lo, hi = out["services"][0]["p_down_interval"]
        assert lo < exact < hi and hi - lo < 0.04
    assert one["snapshot"]["sha256"] == s.sha256() and one["seed"] == 42 and one["trials"] == trials
    assert one["model_version"] == outage.MODEL_VERSION and len(one["assumptions"]) >= 4 and "Not a prediction" in one["disclaimer"]
    assert outage.wilson(0, 100)[0] == 0.0 and outage.wilson(100, 100)[1] == 1.0 and outage.wilson(50, 100) == [0.403832, 0.596168]


def test_limits_refuse_and_unknown_nodes_are_errors():
    s = chain()
    with pytest.raises(outage.RunTooLarge) as e:
        outage.run(s, trials=100, seed=0, asset_failure_probability=0.1, max_node_trials=199)
    assert e.value.node_trials == 200
    with pytest.raises(KeyError):
        outage.run(s, trials=1, seed=0, asset_failure_probability=0.1, fixed_failures=["nope"])
    for bad in ({"trials": 0}, {"trials": outage.MAX_TRIALS + 1}, {"asset_failure_probability": 1.5}):
        with pytest.raises(ValueError):
            outage.run(s, **{"trials": 10, "seed": 0, "asset_failure_probability": 0.1, **bad})


@pytest.mark.security
def test_run_is_recorded_audited_reproducible_and_tenant_scoped(tenant_a, tenant_b, monkeypatch):
    tenant_a.seed(events=False)
    assert tenant_b.post("/imports/assets", json.loads((ROOT / "fixtures/synthetic/demo_b_inventory.json").read_text())).status_code == 201
    tenant_b.drain()
    idp = tenant_a.asset_id("demo-idp-01")
    body = {"name": "identity server lost", "asset_failure_probability": 0.1, "trials": 500, "seed": 7, "fixed_failure_ids": [idp]}
    assert tenant_a.post("/simulations/outage", body, role="viewer").status_code == 403
    assert tenant_a.client.post("/api/v1/simulations/outage", json=body).status_code == 401
    r = tenant_a.post("/simulations/outage", body)
    assert r.status_code == 201, r.text
    run = r.json()
    names = {s["external_id"]: s for s in run["services"]}
    assert names["svc-identity"]["p_down"] == 1.0 and names["svc-customer-portal"]["p_down"] == 1.0   # the demo dependency is not redundant
    assert run["seed"] == 7 and run["snapshot"]["assets"] == 2 and run["parameters"]["fixed_failures"] == [idp]
    again = tenant_a.post("/simulations/outage", {**body, "name": "identity server lost, again"}).json()
    assert again["services"] == run["services"] and again["snapshot"]["sha256"] == run["snapshot"]["sha256"] and again["id"] != run["id"]

    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'simulation.run'") == 2
        assert scalar(c, "SELECT count(*) FROM risk_scenarios WHERE model_version = :m", m=outage.MODEL_VERSION) == 2
    listed = tenant_a.get("/simulations", role="viewer").json()["items"]
    assert [i["id"] for i in listed] == [again["id"], run["id"]] and "result" not in listed[0] and listed[0]["snapshot_sha256"] == run["snapshot"]["sha256"]
    detail = tenant_a.get(f"/simulations/{run['id']}", role="viewer").json()
    assert detail["result"]["services"] == run["services"] and detail["network_unchanged"] is True and detail["request"]["seed"] == 7

    # Another tenant sees none of it and cannot name this tenant's nodes.
    assert tenant_b.get("/simulations").json()["items"] == [] and tenant_b.get(f"/simulations/{run['id']}").status_code == 404
    assert tenant_b.post("/simulations/outage", body).status_code == 404
    assert tenant_a.get("/simulations/not-a-uuid").status_code == 404

    # The network changes afterwards: the stored run keeps its result and says the network differs now.
    inv = {"services": [{"external_id": "svc-new", "name": "New service (synthetic)"}],
           "dependencies": [{"service": "svc-new", "depends_on": "svc-identity"}]}
    assert tenant_a.post("/imports/assets", inv).status_code == 201
    tenant_a.drain()                                                      # leave no queued work for a later test's worker
    later = tenant_a.get(f"/simulations/{run['id']}").json()
    assert later["network_unchanged"] is False and later["result"] == detail["result"]

    assert tenant_a.post("/simulations/outage", {**body, "trials": 10_001}).status_code == 422
    assert tenant_a.post("/simulations/outage", {**body, "asset_failure_probability": 2}).status_code == 422
    monkeypatch.setattr(outage, "MAX_NODE_TRIALS", 10)
    big = tenant_a.post("/simulations/outage", body)
    assert big.status_code == 413 and big.json()["error"]["code"] == "simulation_too_large"
    assert {m for r in simulation_routes.router.routes for m in r.methods} == {"GET", "POST"}


def test_a_tenant_without_dependencies_gets_a_clear_refusal(tenant_a):
    r = tenant_a.post("/simulations/outage", {"name": "nothing declared", "asset_failure_probability": 0.1})
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_network"
