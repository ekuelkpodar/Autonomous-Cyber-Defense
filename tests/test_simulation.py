"""Recorded what-if simulations (M4.1): a seeded random-outage model over the dependency snapshot."""
import json
from pathlib import Path

import pytest

from apps.api.routes import simulation as simulation_routes
from packages.core.db import execute, scalar
from packages.network_science import snapshot
from packages.network_science.snapshot import Snapshot
from packages.simulation import compare, outage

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

    # A changed redundancy flag alone changes what a run would give, so a run recorded now sees it. A run recorded
    # with the earlier snapshot version is checked the way it was recorded, and says its check does not cover the flag.
    new = tenant_a.post("/simulations/outage", body).json()
    assert tenant_a.get(f"/simulations/{new['id']}").json()["network_check_covers_redundancy"] is True
    with tenant_a.conn() as c:
        old_digest = snapshot.load(c).sha256("dependency-snapshot-1.0")
    with tenant_a.conn() as c:
        execute(c, """INSERT INTO risk_scenarios (id, tenant_id, name, model_version, request, result, actor_id)
                      SELECT gen_random_uuid(), tenant_id, 'recorded before 1.1', model_version, request,
                             jsonb_set(jsonb_set(result, '{snapshot,version}', '"dependency-snapshot-1.0"'), '{snapshot,sha256}', to_jsonb(CAST(:d AS text))),
                             actor_id FROM risk_scenarios WHERE id = CAST(:i AS uuid)""", d=old_digest, i=new["id"])
        old_id = str(scalar(c, "SELECT id FROM risk_scenarios WHERE name = 'recorded before 1.1'"))
    inv["dependencies"][0]["redundant"] = True
    assert tenant_a.post("/imports/assets", inv).status_code == 201
    tenant_a.drain()
    assert tenant_a.get(f"/simulations/{new['id']}").json()["network_unchanged"] is False
    old = tenant_a.get(f"/simulations/{old_id}").json()
    assert old["network_unchanged"] is True and old["network_check_covers_redundancy"] is False

    assert tenant_a.post("/simulations/outage", {**body, "trials": 10_001}).status_code == 422
    assert tenant_a.post("/simulations/outage", {**body, "asset_failure_probability": 2}).status_code == 422
    monkeypatch.setattr(outage, "MAX_NODE_TRIALS", 10)
    big = tenant_a.post("/simulations/outage", body)
    assert big.status_code == 413 and big.json()["error"]["code"] == "simulation_too_large"
    assert {m for r in simulation_routes.router.routes for m in r.methods} == {"GET", "POST"}


def test_a_tenant_without_dependencies_gets_a_clear_refusal(tenant_a):
    r = tenant_a.post("/simulations/outage", {"name": "nothing declared", "asset_failure_probability": 0.1})
    assert r.status_code == 409 and r.json()["error"]["code"] == "no_network"


# ---- M4.2: a protection assumption and the comparison of two runs --------------------------------
def _stored(name: str, result: dict) -> dict:
    return {"id": name, "name": name, "created_at": None, "result": result}


def test_protected_asset_never_fails_and_paired_runs_differ_only_where_the_protection_acts():
    s = chain()
    kw = {"trials": 2000, "seed": 5, "asset_failure_probability": 0.3}
    base = outage.run(s, **kw)
    shielded = outage.run(s, **kw, protected=["idp"])
    b, p = by_id(base), by_id(shielded)
    assert p["identity"]["down_trials"] == 0 and b["identity"]["down_trials"] > 500
    # The web server had the same draws in both runs: what hangs on it alone is unchanged, trial for trial.
    assert p["portal"]["down_trials"] == b["portal"]["down_trials"] and p["reports"]["down_trials"] == b["reports"]["down_trials"]
    assert p["portal"]["degraded_trials"] == 0 and b["portal"]["degraded_trials"] > 0
    assert shielded["parameters"]["protected"] == ["idp"] and base["parameters"]["protected"] == []
    with pytest.raises(KeyError):
        outage.run(s, **kw, protected=["identity"])                          # a service is not an asset
    with pytest.raises(ValueError):
        outage.run(s, **kw, protected=["idp"], fixed_failures=["idp"])

    c = compare.compare(_stored("base", base), _stored("shielded", shielded))
    assert c["same_network"] and c["paired"] and c["changed_parameters"] == ["protected"] and "same draw" in c["reading"]
    first = c["services"][0]
    assert first["id"] == "identity" and first["difference"] == round(-b["identity"]["p_down"], 6) and first["intervals_overlap"] is False
    assert {r["id"]: r["difference"] for r in c["services"]}["portal"] == 0.0
    assert c["services_down_mean"]["difference"] < 0 and "Not a forecast" in c["disclaimer"]


def test_comparison_says_when_runs_are_not_paired_or_not_on_the_same_network():
    s = chain()
    one = outage.run(s, trials=500, seed=1, asset_failure_probability=0.2)
    other_seed = outage.run(s, trials=500, seed=2, asset_failure_probability=0.2)
    c = compare.compare(_stored("one", one), _stored("other", other_seed))
    assert c["same_network"] and not c["paired"] and "sampling noise" in c["reading"] and all(r["intervals_overlap"] for r in c["services"])
    bigger = chain()
    bigger.add_edge("billing", "portal")
    grown = outage.run(bigger, trials=500, seed=1, asset_failure_probability=0.2)
    c = compare.compare(_stored("one", one), _stored("grown", grown))
    assert not c["same_network"] and not c["paired"] and "network differed" in c["reading"]
    earlier = _stored("earlier", {**one, "snapshot": {**one["snapshot"], "version": "dependency-snapshot-1.0", "sha256": s.sha256("dependency-snapshot-1.0")}})
    unknown = compare.compare(earlier, _stored("one", one))
    assert unknown["same_network"] is None and not unknown["paired"] and "not known" in unknown["reading"]
    only_b = next(r for r in c["services"] if r["id"] == "billing")
    assert only_b["p_down_a"] is None and only_b["difference"] is None and only_b["intervals_overlap"] is None
    old = {**one, "parameters": {k: v for k, v in one["parameters"].items() if k != "protected"}}     # a run stored by model 1.0
    assert compare.compare(_stored("old", old), _stored("one", one))["changed_parameters"] == []


@pytest.mark.security
def test_compare_api_reads_two_stored_runs_of_this_tenant_only(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    idp = tenant_a.asset_id("demo-idp-01")
    body = {"name": "baseline", "asset_failure_probability": 0.2, "trials": 400, "seed": 3}
    base = tenant_a.post("/simulations/outage", body).json()
    prot = tenant_a.post("/simulations/outage", {**body, "name": "identity server protected", "protected_asset_ids": [idp]})
    assert prot.status_code == 201, prot.text
    c = tenant_a.get("/simulations/compare", role="viewer", params={"a": base["id"], "b": prot.json()["id"]})
    assert c.status_code == 200, c.text
    out = c.json()
    names = {r["name"]: r for r in out["services"]}
    assert out["paired"] and out["changed_parameters"] == ["protected"] and out["a"]["name"] == "baseline"
    assert names["Identity Service (synthetic)"]["p_down_b"] == 0.0 and names["Identity Service (synthetic)"]["difference"] < 0
    assert names["Customer Portal (synthetic)"]["difference"] < 0                # it depended on identity without redundancy
    # Contradictory or foreign assumptions are refused; another tenant can compare nothing of this one.
    assert tenant_a.post("/simulations/outage", {**body, "protected_asset_ids": [idp], "fixed_failure_ids": [idp]}).status_code == 422
    svc = next(s["id"] for s in base["services"])
    assert tenant_a.post("/simulations/outage", {**body, "protected_asset_ids": [svc]}).status_code == 404
    assert tenant_b.get("/simulations/compare", params={"a": base["id"], "b": prot.json()["id"]}).status_code == 404
    assert tenant_a.get("/simulations/compare", params={"a": base["id"], "b": "nope"}).status_code == 404
    older = tenant_a.post("/risk/scenarios", {"name": "older model", "disrupted_service_ids": [svc]}).json()
    assert tenant_a.get("/simulations/compare", params={"a": base["id"], "b": older["id"]}).status_code == 422


# ---- single-protection ranking ------------------------------------------------------------------
def fan() -> Snapshot:
    """`hub` supports three services, `leaf` one, `spare` none that matter (its only service also needs hub)."""
    s = Snapshot()
    for a in ("hub", "leaf", "spare"):
        s.add_node(a, kind="asset", name=a)
    for svc in ("s1", "s2", "s3"):
        s.add_edge(svc, "hub", "supported_by")
    s.add_edge("s4", "leaf", "supported_by")
    s.add_edge("s3", "spare", "supported_by")
    return s


def test_ranking_orders_single_protections_and_matches_separate_paired_runs():
    from packages.simulation import options
    s, kw = fan(), dict(trials=2000, seed=7, asset_failure_probability=0.3)
    out = options.rank(s, **kw)
    assert [o["asset_id"] for o in out["options"]] == ["hub", "leaf", "spare"] and [o["rank"] for o in out["options"]] == [1, 2, 3]
    base = outage.run(s, **kw)
    assert out["baseline"]["services_down"] == base["services_down"]
    for o in out["options"]:                                   # each option is exactly the run a person could request
        alone = outage.run(s, **kw, protected=[o["asset_id"]])
        assert o["services_down_mean"] == alone["services_down"]["mean"]
        assert o["reduction"] == pytest.approx(base["services_down"]["mean"] - alone["services_down"]["mean"], abs=1e-5)
        assert o["reduction_interval"][0] <= o["reduction"] <= o["reduction_interval"][1] and o["reduction"] >= 0
    hub, leaf, spare = out["options"]
    # Exact answers: protecting hub saves s1 and s2 whenever hub fails (2 x 0.3) and s3 when hub fails and spare does not.
    # A 95% interval misses about one time in twenty, so coverage is checked over many seeds, not on one.
    exact = {"hub": 0.6 + 0.3 * 0.7, "leaf": 0.3, "spare": 0.3 * 0.7}
    covered = total = 0
    for seed in range(40):
        for o in options.rank(s, trials=400, seed=seed, asset_failure_probability=0.3)["options"]:
            total += 1
            covered += o["reduction_interval"][0] <= exact[o["asset_id"]] <= o["reduction_interval"][1]
    assert covered / total >= 0.88
    assert hub["distinguishable_from_next"] is True and spare["distinguishable_from_next"] is None
    assert options.rank(s, **kw) == out                         # reproducible
    assert "per_trial" not in json.dumps(out) and "not a recommendation" in out["disclaimer"]
    assert "combinations are not searched exhaustively" in out["search"]


def test_ranking_reports_no_effect_and_indistinguishable_options_instead_of_inventing_an_order():
    from packages.simulation import options
    s = Snapshot()
    for a in ("x", "y", "idle"):
        s.add_node(a, kind="asset", name=a)
    s.add_edge("svc-x", "x", "supported_by")
    s.add_edge("svc-y", "y", "supported_by")
    out = options.rank(s, trials=300, seed=3, asset_failure_probability=0.2)
    by = {o["asset_id"]: o for o in out["options"]}
    assert by["idle"]["reduction"] == 0 and by["idle"]["trials_changed"] == 0 and out["no_effect"] == 1
    first = out["options"][0]
    assert {first["asset_id"], out["options"][1]["asset_id"]} == {"x", "y"} and first["distinguishable_from_next"] is False
    never = options.rank(s, trials=50, seed=3, asset_failure_probability=0.0)
    assert never["no_effect"] == 3 and all(o["reduction_interval"] == [0.0, 0.0] for o in never["options"])


def test_ranking_limits_and_contradictions_are_refused():
    from packages.simulation import options
    s = fan()
    with pytest.raises(outage.RunTooLarge):
        options.rank(s, trials=1000, seed=1, asset_failure_probability=0.1, max_node_trials=11_999)    # (3 + 1) x 3 x 1000
    with pytest.raises(KeyError):
        options.rank(s, trials=10, seed=1, asset_failure_probability=0.1, candidates=["s1"])           # a service, not an asset
    with pytest.raises(ValueError):
        options.rank(s, trials=10, seed=1, asset_failure_probability=0.1, fixed_failures=["hub"], candidates=["hub"])
    fixed = options.rank(s, trials=10, seed=1, asset_failure_probability=0.1, fixed_failures=["hub"])
    assert {o["asset_id"] for o in fixed["options"]} == {"leaf", "spare"}                             # a fixed failure is not a candidate


def test_ranking_api_records_a_run_and_changes_nothing_else(tenant_a, tenant_b):
    tenant_a.seed()
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("alerts", "action_plans", "risk_assessments")}   # noqa: S608
    body = {"name": "Which asset matters most", "asset_failure_probability": 0.2, "trials": 500, "seed": 11}
    r = tenant_a.post("/simulations/protection-options", body)
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["model_version"] == "protection-options-1.3" and len(out["options"]) == out["snapshot"]["assets"] >= 2
    assert tenant_a.post("/simulations/protection-options", body).json()["options"] == out["options"]
    got = tenant_a.get(f"/simulations/{out['id']}").json()
    assert got["result"]["options"] == out["options"] and got["network_unchanged"] is True
    assert tenant_b.get(f"/simulations/{out['id']}").status_code == 404
    assert tenant_a.post("/simulations/protection-options", body, role="viewer").status_code == 403
    assert tenant_a.post("/simulations/protection-options", {**body, "candidate_asset_ids": ["00000000-0000-0000-0000-000000000000"]}).status_code == 404
    plain = tenant_a.post("/simulations/outage", {"name": "plain run", "asset_failure_probability": 0.2, "trials": 500, "seed": 11}).json()
    assert tenant_a.get(f"/simulations/compare?a={out['id']}&b={plain['id']}").status_code == 422      # a ranking is not a run to compare
    with tenant_a.conn() as c:
        assert {t: scalar(c, f"SELECT count(*) FROM {t}") for t in before} == before                    # noqa: S608


def together() -> Snapshot:
    """Five services each need a, b and d; three need only c. Protecting c is the best single step (3 x 0.3 = 0.9 against
    5 x 0.3 x 0.49 = 0.735) but the best pair is two of a, b, d (5 x 0.357 = 1.785 against 0.9 + 0.735 = 1.635)."""
    s = Snapshot()
    for a in ("a", "b", "c", "d"):
        s.add_node(a, kind="asset", name=a)
    for svc in ("x1", "x2", "x3", "x4", "x5"):
        for a in ("a", "b", "d"):
            s.add_edge(svc, a, "supported_by")
    for svc in ("y1", "y2", "y3"):
        s.add_edge(svc, "c", "supported_by")
    return s


def test_pairs_are_searched_exhaustively_and_the_greedy_sequence_is_labelled_and_can_be_worse():
    from packages.simulation import options
    s, kw = together(), dict(trials=3000, seed=5, asset_failure_probability=0.3)
    pairs = options.rank(s, **kw, set_size=2, greedy_steps=2)
    assert len(pairs["options"]) == 6 and all(len(o["asset_ids"]) == 2 and o["asset_id"] is None for o in pairs["options"])
    best = pairs["options"][0]
    assert set(best["asset_ids"]) <= {"a", "b", "d"} and best["name"].count(" + ") == 1
    alone = outage.run(s, **kw, protected=best["asset_ids"])
    assert best["services_down_mean"] == alone["services_down"]["mean"]
    # Exact: a pair from a, b, d leaves the five services down only when the third fails: 5 x (0.657 - 0.3) = 1.785.
    assert best["reduction_interval"][0] - 0.05 <= 1.785 <= best["reduction_interval"][1] + 0.05
    assert best["beyond_sum_of_singles"] > 0.05                      # the two help much more together than their single effects add up to
    greedy = pairs["greedy"]
    assert [g["step"] for g in greedy["steps"]] == [1, 2] and greedy["steps"][0]["added_asset_id"] == "c"
    assert greedy["steps"][1]["reduction"] < best["reduction"]        # greedy took c first and missed the best pair
    assert "not proven to find the best set" in greedy["method"] and greedy["steps"][0]["runner_up_name"]
    assert options.rank(s, **kw, set_size=2, greedy_steps=2) == pairs and '"_d"' not in json.dumps(pairs) and '"_added"' not in json.dumps(pairs)
    assert options.rank(s, **kw)["greedy"] is None
    with pytest.raises(ValueError):
        options.rank(s, **kw, set_size=3)
    with pytest.raises(outage.RunTooLarge):
        options.rank(s, trials=1000, seed=1, asset_failure_probability=0.1, set_size=2, max_node_trials=(4 + 6 + 1) * 4 * 1000 - 1)


def test_partly_effective_protection_sits_between_none_and_full_and_stays_paired():
    s = Snapshot()
    s.add_node("a", kind="asset")
    s.add_edge("svc", "a", "supported_by")
    kw = dict(trials=4000, seed=9, asset_failure_probability=0.4, keep_trials=True)
    none, half, full = (outage.run(s, **kw, protected=["a"], protection_effectiveness=e) for e in (0.0, 0.5, 1.0))
    assert none["per_trial"] == outage.run(s, **kw)["per_trial"]                       # effectiveness 0 is no protection at all
    assert full["services_down"]["mean"] == 0
    assert all(f <= h <= n for f, h, n in zip(full["per_trial"], half["per_trial"], none["per_trial"], strict=True))   # trial by trial
    lo, hi = half["services"][0]["p_down_interval"]
    assert lo <= 0.4 * 0.5 <= hi and half["parameters"]["protection_effectiveness"] == 0.5
    assert outage.MODEL_VERSION.endswith("1.3") and any("effectiveness the requester chose" in a for a in outage.ASSUMPTIONS)
    with pytest.raises(ValueError):
        outage.run(s, trials=10, seed=1, asset_failure_probability=0.1, protection_effectiveness=1.5)
    old = {"id": "o", "name": "old", "result": {**full, "parameters": {k: v for k, v in full["parameters"].items() if k != "protection_effectiveness"}}}
    new = {"id": "n", "name": "new", "result": half}
    assert compare.compare(old, new)["changed_parameters"] == ["protection_effectiveness"]   # a run stored before 1.2 counts as fully effective


def test_ranking_api_accepts_pairs_greedy_and_effectiveness(tenant_a):
    tenant_a.seed()
    body = {"name": "Pairs with half-effective protection", "asset_failure_probability": 0.2, "trials": 300, "seed": 4,
            "set_size": 2, "greedy_steps": 2, "protection_effectiveness": 0.5}
    out = tenant_a.post("/simulations/protection-options", body)
    assert out.status_code == 201, out.text
    out = out.json()
    assert out["parameters"]["protection_effectiveness"] == 0.5 and out["parameters"]["set_size"] == 2
    assert all(len(o["asset_ids"]) == 2 for o in out["options"]) and len(out["greedy"]["steps"]) == 2
    assert tenant_a.post("/simulations/protection-options", {**body, "set_size": 3}).status_code == 422
    assert tenant_a.post("/simulations/protection-options", {**body, "greedy_steps": 6}).status_code == 422
    run = tenant_a.post("/simulations/outage", {"name": "half effective", "asset_failure_probability": 0.2, "trials": 300, "seed": 4,
                                                "protected_asset_ids": [tenant_a.asset_id("demo-idp-01")], "protection_effectiveness": 0.5})
    assert run.status_code == 201 and run.json()["parameters"]["protection_effectiveness"] == 0.5


def test_per_asset_effectiveness_and_assumed_cost_change_the_order_only_as_stated():
    from packages.simulation import options
    s, kw = fan(), dict(trials=2000, seed=7, asset_failure_probability=0.3)
    plain = options.rank(s, **kw)
    assert all(o["assumed_cost"] is None and o["reduction_per_cost"] is None for o in plain["options"])
    # The same numbers with a cost attached: the reductions do not move, only the order by cost does.
    cost = {"hub": 10.0, "leaf": 1.0, "spare": 1.0}
    stated = options.rank(s, **kw, cost_by_asset=cost)
    assert [(o["asset_id"], o["reduction"]) for o in stated["options"]] == [(o["asset_id"], o["reduction"]) for o in plain["options"]]
    by_cost = options.rank(s, **kw, cost_by_asset=cost, order_by="reduction_per_cost", greedy_steps=2)
    assert [o["asset_id"] for o in by_cost["options"]] == ["leaf", "spare", "hub"]
    reductions = {o["asset_id"]: o["reduction"] for o in plain["options"]}
    for o in by_cost["options"]:
        assert o["reduction"] == reductions[o["asset_id"]] and o["assumed_cost"] == cost[o["asset_id"]]
        assert o["reduction_per_cost"] == pytest.approx(o["reduction"] / o["assumed_cost"], abs=1e-8)
    assert by_cost["options"][0]["distinguishable_from_next"] is True            # 0.30 against 0.21 per unit, 2000 trials
    assert "cost the requester assumed" in by_cost["objective"] and "not interpreted" in by_cost["objective"]
    assert [g["added_asset_id"] for g in by_cost["greedy"]["steps"]] == ["leaf", "spare"]
    assert by_cost["greedy"]["steps"][1]["assumed_cost"] == 2.0 and "per unit of its assumed cost" in by_cost["greedy"]["method"]
    assert by_cost["parameters"]["assumed_cost_by_asset"] == cost and by_cost["parameters"]["order_by"] == "reduction_per_cost"
    # A pair's cost is the sum; a pair with one unpriced asset has no cost rather than a guessed one.
    pairs = options.rank(s, **kw, set_size=2, cost_by_asset={"hub": 10.0, "leaf": 1.0})
    costs = {tuple(o["asset_ids"]): o["assumed_cost"] for o in pairs["options"]}
    assert costs == {("hub", "leaf"): 11.0, ("hub", "spare"): None, ("leaf", "spare"): None}

    # Effectiveness per asset: a protection assumed useless on hub changes nothing there and leaves the others as they were.
    mixed = options.rank(s, **kw, effectiveness_by_asset={"hub": 0.0})
    by = {o["asset_id"]: o for o in mixed["options"]}
    assert by["hub"]["reduction"] == 0 and by["hub"]["trials_changed"] == 0
    assert by["leaf"]["reduction"] == reductions["leaf"] and by["spare"]["reduction"] == reductions["spare"]
    alone = outage.run(s, **kw, protected=["hub", "leaf"], protection_effectiveness=1.0, effectiveness_by_asset={"hub": 0.5})
    assert alone["parameters"]["protection_effectiveness_by_asset"] == {"hub": 0.5}
    full = outage.run(s, **kw, protected=["hub", "leaf"])
    assert full["services_down"]["mean"] < alone["services_down"]["mean"] < outage.run(s, **kw, protected=["leaf"])["services_down"]["mean"]

    for bad in (dict(cost_by_asset={"hub": 1.0}, order_by="reduction_per_cost"),      # a candidate without a cost
                dict(cost_by_asset={"hub": 0.0}), dict(cost_by_asset={"nobody": 1.0}),
                dict(effectiveness_by_asset={"hub": 1.2}), dict(order_by="criticality")):
        with pytest.raises(ValueError):
            options.rank(s, **kw, **bad)
    with pytest.raises(ValueError):                                                    # effectiveness for an unprotected asset
        outage.run(s, **kw, protected=["leaf"], effectiveness_by_asset={"hub": 0.5})
    old = {"id": "o", "name": "old", "result": {**full, "parameters": {k: v for k, v in full["parameters"].items()
                                                                       if k != "protection_effectiveness_by_asset"}}}
    assert compare.compare(old, {"id": "n", "name": "new", "result": alone})["changed_parameters"] == ["protection_effectiveness_by_asset"]


def test_ranking_api_takes_costs_as_the_requesters_assumption_and_refuses_a_partial_price_list(tenant_a):
    tenant_a.seed()
    idp, web = tenant_a.asset_id("demo-idp-01"), tenant_a.asset_id("demo-web-01")
    body = {"name": "Two candidates with assumed costs", "asset_failure_probability": 0.2, "trials": 300, "seed": 4,
            "candidate_asset_ids": [idp, web], "assumed_cost_by_asset": {idp: 5, web: 1}, "order_by": "reduction_per_cost",
            "protection_effectiveness_by_asset": {idp: 0.5}}
    out = tenant_a.post("/simulations/protection-options", body)
    assert out.status_code == 201, out.text
    out = out.json()
    assert out["model_version"] == "protection-options-1.3" and out["parameters"]["assumed_cost_by_asset"] == {idp: 5, web: 1}
    assert all(o["reduction_per_cost"] is not None for o in out["options"])
    stored = tenant_a.get(f"/simulations/{out['id']}").json()
    assert stored["request"]["assumed_cost_by_asset"] == {idp: 5, web: 1}                 # recorded with the run, nowhere else
    partial = tenant_a.post("/simulations/protection-options", {**body, "assumed_cost_by_asset": {idp: 5}})
    assert partial.status_code == 422 and partial.json()["error"]["code"] == "cost_missing"
    for change in ({"assumed_cost_by_asset": {idp: 0, web: 1}}, {"assumed_cost_by_asset": {idp: -1, web: 1}},
                   {"candidate_asset_ids": [web], "order_by": "reduction"},               # a cost for a non-candidate
                   {"protection_effectiveness_by_asset": {idp: 1.5}}):
        assert tenant_a.post("/simulations/protection-options", {**body, **change}).status_code == 422
    run = {"name": "override without protection", "asset_failure_probability": 0.2, "trials": 100,
           "protection_effectiveness_by_asset": {idp: 0.5}}
    assert tenant_a.post("/simulations/outage", run).status_code == 422
    assert tenant_a.post("/simulations/outage", {**run, "protected_asset_ids": [idp]}).status_code == 201


def test_a_budget_ranks_only_what_fits_and_says_what_it_did_not_search():
    from packages.simulation import options
    s, kw = fan(), dict(trials=2000, seed=7, asset_failure_probability=0.3)
    cost = {"hub": 10.0, "leaf": 1.0, "spare": 1.0}
    free = options.rank(s, **kw, set_size=2, cost_by_asset=cost)
    assert free["over_budget"] == 0 and free["parameters"]["cost_budget"] is None and len(free["options"]) == 3
    # Budget 2: hub and every pair with hub are out of reach; the two cheap assets and their pair remain, ranked together.
    out = options.rank(s, **kw, set_size=2, cost_by_asset=cost, cost_budget=2.0, greedy_steps=3)
    assert [tuple(o["asset_ids"]) for o in out["options"]] == [("leaf", "spare"), ("leaf",), ("spare",)]
    assert out["over_budget"] == 3 and all(o["assumed_cost"] <= 2.0 for o in out["options"])
    assert "fits the budget" in out["search"] and "not searched exhaustively" in out["search"]
    pair = out["options"][0]
    assert pair["reduction"] == next(o["reduction"] for o in free["options"] if o["asset_ids"] == ["leaf", "spare"])   # same paired run
    assert "beyond_sum_of_singles" in pair and "beyond_sum_of_singles" not in out["options"][1]
    # The greedy sequence stops when nothing else fits and says so; it never takes hub.
    steps = out["greedy"]["steps"]
    assert [g["added_asset_id"] for g in steps] == ["leaf", "spare"] and out["greedy"]["stopped"] == "no remaining asset fits the budget"
    assert steps[-1]["assumed_cost"] == 2.0
    # Budget 1 with single assets: hub, the largest reduction, is not offered.
    one = options.rank(s, **kw, cost_by_asset=cost, cost_budget=1.0)
    assert [o["asset_id"] for o in one["options"]] == ["leaf", "spare"] and one["over_budget"] == 1
    nothing = options.rank(s, **kw, cost_by_asset=cost, cost_budget=0.5)
    assert nothing["options"] == [] and nothing["over_budget"] == 3 and nothing["no_effect"] == 0
    for bad in (dict(cost_by_asset={"hub": 1.0}, cost_budget=5.0), dict(cost_by_asset=cost, cost_budget=0.0)):
        with pytest.raises(ValueError):
            options.rank(s, **kw, **bad)


def test_ranking_api_takes_a_budget_only_with_a_full_price_list(tenant_a):
    tenant_a.seed()
    idp, web = tenant_a.asset_id("demo-idp-01"), tenant_a.asset_id("demo-web-01")
    body = {"name": "Under a budget", "asset_failure_probability": 0.2, "trials": 300, "seed": 4, "set_size": 2,
            "candidate_asset_ids": [idp, web], "assumed_cost_by_asset": {idp: 5, web: 1}, "cost_budget": 5}
    out = tenant_a.post("/simulations/protection-options", body)
    assert out.status_code == 201, out.text
    out = out.json()
    assert out["model_version"] == "protection-options-1.3" and out["parameters"]["cost_budget"] == 5 and out["over_budget"] == 1
    assert sorted(len(o["asset_ids"]) for o in out["options"]) == [1, 1]
    missing = tenant_a.post("/simulations/protection-options", {**body, "assumed_cost_by_asset": {idp: 5}})
    assert missing.status_code == 422 and missing.json()["error"]["code"] == "cost_missing"
    assert tenant_a.post("/simulations/protection-options", {**body, "cost_budget": 0}).status_code == 422


def test_costs_that_add_up_to_the_budget_fit_it_whatever_binary_fractions_make_of_the_sum():
    from packages.simulation import options
    assert 0.1 + 0.2 > 0.3 and 0.1 + 0.2 <= 0.3 + options.COST_EPS      # the comparison the ranking makes
