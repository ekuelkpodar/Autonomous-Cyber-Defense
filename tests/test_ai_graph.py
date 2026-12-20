"""AI inventory in the graph projection: declared records only, tenant-bound, rebuildable."""
from packages.aigov import demo
from packages.core.db import scalar
from packages.graph.projection import NODE_QUERIES, project_tenant, reconcile


def seeded(t):
    with t.conn() as c:
        demo.seed_freight(c, t.id, t.users["analyst"], "SHADOW")
        project_tenant(c, t.id)
        assert reconcile(c, t.id)["consistent"]
        return str(scalar(c, "SELECT id FROM ai_delegations ORDER BY created_at LIMIT 1"))


def test_ai_inventory_is_projected_as_declared_edges_and_can_be_rebuilt(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    key = f"AiDelegation:{seeded(tenant_a)}"
    g = tenant_a.get("/graph/neighborhood", params={"node_key": key, "hops": 2}).json()
    rels = {(e["src_key"].split(":")[0], e["rel"], e["dst_key"].split(":")[0]) for e in g["edges"]}
    assert {("AiDelegation", "DELEGATES_TO", "AiAgent"), ("AiDelegation", "PERMITS_TOOL", "AiTool"),
            ("AiDelegation", "PERMITS_DESTINATION", "AiDestination"), ("AiAgent", "RUNS_ON", "Asset")} <= rels, rels
    ai_edges = [e for e in g["edges"] if e["src_key"].startswith("Ai")]
    assert ai_edges and all(e["asserted"] is True for e in ai_edges)      # declared, never an observation
    for n in g["nodes"]:
        if n["label"].startswith("Ai"):
            assert n["data_label"] == "synthetic" and "purpose" not in n["props"] and "manifest_sha256" not in n["props"]
    # Another tenant cannot read it, and its own graph holds none of it.
    other = tenant_b.get("/graph/neighborhood", params={"node_key": key})
    assert other.status_code == 404 or other.json().get("nodes") == [], other.text
    # Revoking is a change to the source table; the next projection carries it.
    did = key.split(":")[1]
    assert tenant_a.post(f"/ai/delegations/{did}/revoke", {}, role="tenant_admin").status_code == 200
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND processed_at IS NULL") >= 1
        project_tenant(c, tenant_a.id)
    g = tenant_a.get("/graph/neighborhood", params={"node_key": key}).json()
    assert next(n for n in g["nodes"] if n["node_key"] == key)["props"]["revoked"] is True


def test_ai_node_queries_carry_no_free_text_columns():
    for label in ("AiAgent", "AiTool", "AiDestination", "AiDelegation"):
        sql = NODE_QUERIES[label]
        assert "purpose" not in sql and "manifest" not in sql and "task_ref" not in sql and "NULL::uuid AS owner" in sql


def test_ai_inventory_is_exported_as_declarations_and_conforms(tenant_a, tenant_b):
    from packages.semantic import export as sem
    from packages.semantic import selfcheck
    tenant_a.seed()
    tenant_b.seed()
    seeded(tenant_a)
    with tenant_a.conn() as c:
        g, stats = sem.build_graph(c, {"id": tenant_a.id, "slug": tenant_a.slug, "name": "Test tenant"})
    assert all(stats["entities"][k] >= 1 for k in ("ai_agent", "ai_tool", "ai_destination", "ai_delegation"))
    assert stats["relationships"]["ai_delegates_to"] == stats["entities"]["ai_delegation"]
    assert stats["relationships"]["ai_permits_tool"] >= 1 and stats["relationships"]["ai_runs_on"] >= 1
    report = sem.validate_graph(g)
    assert report["conforms"] is True, report["results"][:3]
    q = {x["id"]: x["sparql"] for x in selfcheck.competency_questions()}
    assert selfcheck.answer(g, q["CQ-19"]) == [] and selfcheck.answer(g, q["CQ-18"])
    text = sem.serialize(g, "nt")
    assert "purpose" not in text.lower() and "manifest" not in text.lower()
    with tenant_b.conn() as c:                      # the other tenant's export holds none of it
        _, other = sem.build_graph(c, {"id": tenant_b.id, "slug": tenant_b.slug, "name": "Other tenant"})
    assert other["entities"]["ai_agent"] == 0 and other["relationships"]["ai_delegates_to"] == 0
