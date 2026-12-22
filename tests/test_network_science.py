"""Network science core (M3.1): a tenant-scoped dependency snapshot and declared structural measures,
checked on small networks whose answers are known by hand."""
import json
from pathlib import Path

import pytest

from apps.api.routes import network as network_routes
from packages.network_science import metrics as M
from packages.network_science import snapshot as S

ROOT = Path(__file__).resolve().parents[1]


def net(*edges: tuple[str, str], nodes: tuple[str, ...] = ()) -> S.Snapshot:
    s = S.Snapshot()
    for n in nodes:
        s.add_node(n)
    for a, b in edges:
        s.add_edge(a, b)
    return s


def names(items) -> list[str]:
    return [i["id"] for i in items]


def measure(result: dict, id: str) -> dict:
    return next(m for m in result["measures"] if m["id"] == id)


# ---- known answers (no database) -----------------------------------------------------------------
def test_path_has_the_chain_the_cut_points_and_the_betweenness_worked_out_by_hand():
    s = net(("a", "b"), ("b", "c"), ("c", "d"))                       # a relies on b, b on c, c on d
    assert M.values(s, "transitive_dependents") == {"a": 0, "b": 1, "c": 2, "d": 3}
    assert M.values(s, "direct_dependents") == {"a": 0, "b": 1, "c": 1, "d": 1}
    assert M.values(s, "direct_dependencies") == {"a": 1, "b": 1, "c": 1, "d": 0}
    bt = M.values(s, "betweenness")                                   # 2 of the 6 ordered pairs pass through b, and through c
    assert bt == pytest.approx({"a": 0, "b": 2 / 6, "c": 2 / 6, "d": 0})
    st = M.analyse(s)["structure"]
    assert st["longest_chain"]["computed"] and st["longest_chain"]["length"] == 3 and names(st["longest_chain"]["items"]) == ["a", "b", "c", "d"]
    assert names(st["cut_points"]["items"]) == ["b", "c"] and st["bridges"]["count"] == 3
    assert st["components"] == {**st["components"], "count": 1, "sizes": [4]} and st["dependency_cycles"]["count"] == 0
    assert st["density"] == pytest.approx(3 / 12)


def test_star_ranks_the_hub_first_and_pagerank_matches_the_closed_form():
    s = net(*[(f"leaf{i}", "hub") for i in range(5)])
    pr = M.values(s, "pagerank")
    assert sum(pr.values()) == pytest.approx(1.0) and pr["hub"] == pytest.approx(0.875 / (1 - 0.85 / 6 + 0.85), abs=1e-9)
    assert len({round(pr[f"leaf{i}"], 12) for i in range(5)}) == 1 and pr["hub"] > pr["leaf0"]
    assert M.values(s, "direct_dependents")["hub"] == 5 and set(M.values(s, "betweenness").values()) == {0.0}
    out = M.analyse(s, top=3)
    assert names(measure(out, "transitive_dependents")["top"]) == ["hub"]          # zero values are not ranked
    assert names(out["structure"]["cut_points"]["items"]) == ["hub"] and measure(out, "betweenness")["nonzero"] == 0


def test_ring_is_one_dependency_cycle_with_equal_values_and_no_longest_chain():
    ring = [f"n{i}" for i in range(5)]
    s = net(*[(ring[i], ring[(i + 1) % 5]) for i in range(5)])
    assert M.values(s, "pagerank") == pytest.approx(dict.fromkeys(ring, 0.2))
    assert set(M.values(s, "transitive_dependents").values()) == {4.0} and len(set(M.values(s, "betweenness").values())) == 1
    st = M.analyse(s)["structure"]
    assert st["dependency_cycles"]["count"] == 1 and names(st["dependency_cycles"]["items"][0]) == ring
    assert st["longest_chain"] == {**st["longest_chain"], "computed": False, "length": None, "items": [], "reason": "has_cycles"}
    assert st["cut_points"]["count"] == 0 and st["bridges"]["count"] == 0


def test_two_components_a_cycle_inside_a_chain_and_a_self_reference():
    s = net(("a", "b"), ("b", "c"), ("x", "y"), nodes=("lonely",))
    st = M.analyse(s)["structure"]
    assert st["components"]["count"] == 3 and st["components"]["sizes"] == [3, 2, 1]
    s = net(("top", "p"), ("p", "q"), ("q", "p"), ("q", "base"), ("self", "self"))
    td = M.values(s, "transitive_dependents")
    assert td == {"top": 0, "p": 2, "q": 2, "base": 3, "self": 0}        # p and q count each other
    cycles = M.analyse(s)["structure"]["dependency_cycles"]
    assert cycles["count"] == 2 and [names(c) for c in cycles["items"]] == [["p", "q"], ["self"]]


def test_snapshot_digest_ignores_read_order_and_changes_with_the_structure():
    a, b = net(("a", "b"), ("b", "c")), net(("b", "c"), ("a", "b"))
    assert a.sha256() == b.sha256() and M.analyse(a) == M.analyse(b)
    assert net(("a", "b"), ("b", "c"), ("a", "c")).sha256() != a.sha256()
    b.nodes["c"]["kind"] = "asset"
    assert b.sha256() != a.sha256()
    assert M.analyse(S.Snapshot())["structure"]["nodes"] == 0             # an empty network is an answer, not an error


def test_dependents_without_fallback_leave_out_chains_that_cross_a_declared_fallback():
    # app relies on db (redundant) and on cache; report relies on app; db and cache both rely on disk.
    s = S.Snapshot()
    s.add_edge("app", "db", redundant=True)
    s.add_edge("app", "cache")
    s.add_edge("report", "app")
    s.add_edge("db", "disk")
    s.add_edge("cache", "disk")
    assert M.values(s, "transitive_dependents") == {"report": 0, "app": 1, "db": 2, "cache": 2, "disk": 4}
    hard = M.values(s, "dependents_without_fallback")
    assert hard == {"report": 0, "app": 1, "db": 0, "cache": 2, "disk": 4}     # disk is still reached through cache
    s.edges = [(a, b, {**at, "redundant": True} if (a, b) == ("app", "cache") else at) for a, b, at in s.edges]
    assert M.values(s, "dependents_without_fallback") == {"report": 0, "app": 1, "db": 0, "cache": 0, "disk": 2}
    # With no flag set the two measures are the same, and a flag changes the digest but not the 1.0 digest.
    plain = net(("a", "b"), ("b", "c"), ("c", "a"), ("c", "d"))
    assert M.values(plain, "dependents_without_fallback") == M.values(plain, "transitive_dependents")
    flagged = S.Snapshot()
    for a, b in (("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")):
        flagged.add_edge(a, b, redundant=(a, b) == ("c", "a"))
    assert M.values(flagged, "dependents_without_fallback") == {"a": 0, "b": 1, "c": 2, "d": 3}    # the cycle is open without c -> a
    assert flagged.sha256() != plain.sha256() and flagged.sha256("dependency-snapshot-1.0") == plain.sha256("dependency-snapshot-1.0")
    with pytest.raises(ValueError):
        plain.sha256("dependency-snapshot-9")
    decl = {m.id: m.declaration() for m in M.MEASURES}
    assert decl["dependents_without_fallback"]["edge_attributes_used"] == ["redundant"]
    assert {i for i, d in decl.items() if d["edge_attributes_used"]} == {"dependents_without_fallback", "betweenness_without_fallback"}
    assert "not known" in decl["dependents_without_fallback"]["meaning"] and "that declare it" in M.CAUTION


def test_structure_and_betweenness_without_fallback_on_a_square_with_one_declared_fallback():
    # a relies on b and c; b and c rely on d; the dependency of a on c is declared redundant.
    s = S.Snapshot()
    s.add_edge("a", "b")
    s.add_edge("a", "c", redundant=True)
    s.add_edge("b", "d")
    s.add_edge("c", "d")
    st = M.analyse(s)["structure"]
    assert st["cut_points"]["count"] == 0 and st["bridges"]["count"] == 0          # a square has neither
    wf = st["without_fallback"]                                                    # without a-c it is the path a, b, d, c
    assert wf["relationships_left_out"] == 1 and wf["components"] == 1 and wf["bridges"] == 3
    assert [(i["id"], i["also_with_fallbacks"]) for i in wf["cut_points"]["items"]] == [("b", False), ("d", False)]
    assert wf["edge_attributes_used"] == ["redundant"] and "not known" in wf["meaning"]
    # Betweenness: with the fallback, a reaches d by two shortest paths (half through b, half through c);
    # without it, only through b. Six ordered pairs of other nodes for each node.
    assert M.values(s, "betweenness") == pytest.approx({"a": 0, "b": 0.5 / 6, "c": 0.5 / 6, "d": 0})
    assert M.values(s, "betweenness_without_fallback") == pytest.approx({"a": 0, "b": 1 / 6, "c": 0, "d": 0})
    plain = net(("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"))
    assert M.values(plain, "betweenness_without_fallback") == M.values(plain, "betweenness")
    pst = M.analyse(plain)["structure"]["without_fallback"]
    assert pst["relationships_left_out"] == 0 and pst["cut_points"]["count"] == 0 and pst["bridges"] == 0
    # A cut point of the whole network stays marked as one; and every redundant edge left out can split the network.
    line = S.Snapshot()
    line.add_edge("x", "y")
    line.add_edge("y", "z", redundant=True)
    lw = M.analyse(line)["structure"]["without_fallback"]
    assert lw["components"] == 2 and lw["cut_points"]["count"] == 0 and M.analyse(line)["structure"]["cut_points"]["count"] == 1
    big = net(*[(f"n{i}", f"n{i + 1}") for i in range(2_001)])
    assert measure(M.analyse(big, only=["betweenness_without_fallback"]), "betweenness_without_fallback")["reason"] == "too_large"


def test_every_measure_is_declared_and_a_measure_over_its_limit_is_not_computed_rather_than_sampled():
    for m in M.MEASURES:
        d = m.declaration()
        assert d["algorithm"] and d["meaning"] and d["library"].startswith("networkx ") and d["weighted"] is False and d["exact"] is (m.id != "pagerank")
    limit = M.BY_ID["betweenness"].max_nodes
    big = net(nodes=tuple(f"n{i:05d}" for i in range(limit + 1)))
    out = M.analyse(big, only=["betweenness", "direct_dependents"])
    bt = measure(out, "betweenness")
    assert bt["computed"] is False and bt["reason"] == "too_large" and bt["top"] == [] and bt["max"] is None
    assert measure(out, "direct_dependents")["computed"] is True
    with pytest.raises(KeyError):
        M.analyse(big, only=["closeness"])
    assert "not a finding" in out["caution"] and len(M.analyse(net(*[(f"l{i}", "h") for i in range(300)]), top=10_000)["measures"][1]["top"]) == M.MAX_TOP


# ---- on a tenant's records -----------------------------------------------------------------------
def test_snapshot_reads_the_declared_dependencies_of_the_seeded_tenant(tenant_a):
    tenant_a.seed(events=False)
    with tenant_a.conn() as c:
        s = S.load(c)
        again = S.load(c)
    d = s.describe()
    assert d["nodes_by_kind"] == {"service": 2, "asset": 2} and d["edges_by_relation"] == {"supported_by": 2, "depends_on": 1}
    assert d["unlinked_assets"] == 1 and d["sha256"] == again.sha256() and "relies on" in d["edge_direction"]
    by_name = {n["external_id"]: i for i, n in s.nodes.items()}
    td = M.values(s, "transitive_dependents")
    assert {k: td[by_name[k]] for k in by_name} == {"svc-customer-portal": 0, "svc-identity": 1, "demo-web-01": 1, "demo-idp-01": 2}
    out = M.analyse(s)
    assert out["structure"]["longest_chain"]["length"] == 2
    assert [i["external_id"] for i in out["structure"]["longest_chain"]["items"]] == ["svc-customer-portal", "svc-identity", "demo-idp-01"]
    with tenant_a.conn() as c, pytest.raises(S.SnapshotTooLarge) as e:
        S.load(c, max_nodes=3)
    assert e.value.what == "nodes" and e.value.limit == 3
    with tenant_a.conn() as c, pytest.raises(S.SnapshotTooLarge):
        S.load(c, max_edges=2)


@pytest.mark.security
def test_a_tenants_network_contains_only_its_own_records(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    inv_b = json.loads((ROOT / "fixtures/synthetic/demo_b_inventory.json").read_text())
    assert tenant_b.post("/imports/assets", inv_b).status_code == 201
    tenant_b.drain()
    with tenant_a.conn() as c:
        a = S.load(c)
    with tenant_b.conn() as c:
        b = S.load(c)
    assert a.nodes and b.nodes and not set(a.nodes) & set(b.nodes) and a.sha256() != b.sha256()
    text_a, text_b = tenant_a.get("/network/analysis").text, tenant_b.get("/network/analysis").text
    assert not [i for i in b.nodes if i in text_a] and not [i for i in a.nodes if i in text_b]
    assert all(i in text_a for i in a.nodes)                              # every node of a small network is in some list


@pytest.mark.security
def test_network_api_is_read_only_declared_and_bounded(tenant_a, monkeypatch):
    tenant_a.seed(events=False)
    assert all(r.methods == {"GET"} for r in network_routes.router.routes)
    assert tenant_a.client.get("/api/v1/network/analysis").status_code == 401
    decl = tenant_a.get("/network/measures", role="viewer").json()
    assert [m["id"] for m in decl["items"]] == [m.id for m in M.MEASURES] and decl["limits"]["max_nodes"] == S.MAX_NODES
    with tenant_a.conn() as c:
        before = c.exec_driver_sql("SELECT count(*) FROM audit_log").scalar()
    r = tenant_a.get("/network/analysis", role="viewer", params={"top": 2, "measure": ["pagerank", "betweenness"]})
    body = r.json()
    assert r.status_code == 200 and [m["id"] for m in body["measures"]] == ["pagerank", "betweenness"]
    assert all(len(m["top"]) <= 2 and m["computed"] for m in body["measures"]) and body["snapshot"]["nodes"] == 4
    assert body["analysis_version"] == M.ANALYSIS_VERSION and "declared" in body["caution"]
    assert tenant_a.get("/network/analysis", params={"measure": "closeness"}).status_code == 422
    assert tenant_a.get("/network/analysis", params={"top": 0}).status_code == 422
    with tenant_a.conn() as c:                                            # a read writes nothing
        assert c.exec_driver_sql("SELECT count(*) FROM audit_log").scalar() == before
    monkeypatch.setattr(S, "MAX_NODES", 3)
    big = tenant_a.get("/network/analysis")
    assert big.status_code == 413 and big.json()["error"]["code"] == "network_too_large" and big.json()["error"]["details"]["limit"] == 3


def test_two_nodes_that_depend_on_each_other_are_not_joined_by_a_bridge():
    """Removing one of the two relationships between them splits nothing; the one-way link to a third node does."""
    import networkx as nx
    g = nx.DiGraph()
    g.add_edge("a", "b", redundant=False)
    g.add_edge("b", "a", redundant=False)
    g.add_edge("b", "c", redundant=False)
    snap = type("S", (), {"nodes": {v: {"name": v, "kind": "service", "external_id": v, "criticality": 3} for v in "abc"}})()
    out = M.structure(snap, g)
    assert out["bridges"]["count"] == 1 and out["without_fallback"]["bridges"] == 1
