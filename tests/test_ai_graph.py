"""AI inventory in the graph projection: declared records, and since the owner decision of 2026-12-22 the "requested"
edges derived from stored decisions, which are the only AI edges that are not declarations. Tenant-bound, rebuildable."""
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from packages.aigov import demo, service
from packages.aigov.contracts import ProposalIn
from packages.core.db import rows, scalar
from packages.graph.projection import EDGE_QUERIES, NODE_QUERIES, project_tenant, reconcile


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
    # Declared, never an observation, except the edges derived from decisions, which say "requested" and are not asserted.
    assert ai_edges and all(e["asserted"] is (not e["rel"].startswith("REQUESTED_")) for e in ai_edges)
    requested = [e for e in ai_edges if e["rel"].startswith("REQUESTED_")]
    assert requested and all(e.get("status", "inferred") == "inferred" for e in requested)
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
    for label in ("AiAgent", "AiTool", "AiDestination", "AiDelegation", "AiComponent", "AiDocument", "AiCloudResource"):
        sql = NODE_QUERIES[label]
        assert "purpose" not in sql and "manifest" not in sql and "task_ref" not in sql and "NULL::uuid AS owner" in sql
        for kept_out in ("digest", "sha256", "supplier", "training_provenance", "source_ref", "license", "account_ref", "r.owner", " owner,"):
            assert kept_out not in sql, (label, kept_out)
    # No run, event, decision, memory or check is a node; decisions are read only for the two "requested" edges.
    assert not [label for label in NODE_QUERIES if label.startswith("Ai") and label not in
                ("AiAgent", "AiTool", "AiDestination", "AiDelegation", "AiComponent", "AiDocument", "AiCloudResource")]
    for sql in NODE_QUERIES.values():
        assert "ai_decisions" not in sql and "ai_events" not in sql and "ai_runs" not in sql and "ai_memory" not in sql
    reads_decisions = {rel for rel, _s, _d, sql in EDGE_QUERIES if "ai_decisions" in sql}
    assert reads_decisions == {"REQUESTED_TOOL", "REQUESTED_DESTINATION"}
    for rel, _s, _d, sql in EDGE_QUERIES:
        if rel in reads_decisions:
            assert "false AS asserted" in sql and "count(" not in sql and "outcome" not in sql and "reason" not in sql
        assert "ai_events" not in sql and "ai_runs" not in sql and "ai_retrieval_checks" not in sql and "ai_memory" not in sql


def test_components_documents_linked_cloud_resources_and_requested_edges_are_projected(tenant_a, tenant_b):
    from packages.aigov import cloud
    tenant_a.seed()
    tenant_b.seed()
    seeded(tenant_a)
    with tenant_a.conn() as c:
        agent = rows(c, "SELECT id, external_id FROM ai_agents WHERE external_id = 'dispatch-assistant'")[0]
        # A synthetic listing; a person links one of its resources to the agent.
        listing = json.loads((Path(__file__).parent.parent / "fixtures/synthetic/cloud/aws_tagging.json").read_text())
        cloud.import_export(c, tenant_a.id, tenant_a.users["analyst"], fmt="aws-tagging", document=listing,
                            exported_at=datetime.now(UTC) - timedelta(days=1), data_label="synthetic", owner_tag="owner")
    with tenant_a.conn() as c:
        res = [str(r["id"]) for r in rows(c, "SELECT id FROM ai_cloud_resources ORDER BY resource_id")]
        cloud.declare_link(c, tenant_a.id, tenant_a.users["analyst"], resource_id=res[0], agent_id=str(agent["id"]), relation="runs_on")
        assert scalar(c, "SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND processed_at IS NULL") >= 1
        project_tenant(c, tenant_a.id)
        assert reconcile(c, tenant_a.id)["consistent"]
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"AiAgent:{agent['id']}", "hops": 1}).json()
    by_rel = {}
    for e in g["edges"]:
        by_rel.setdefault(e["rel"], []).append(e)
    assert {"USES_COMPONENT", "MAY_RETRIEVE", "STATED_LINK", "REQUESTED_TOOL", "REQUESTED_DESTINATION"} <= set(by_rel), sorted(by_rel)
    assert all(e["asserted"] for r in ("USES_COMPONENT", "MAY_RETRIEVE", "STATED_LINK") for e in by_rel[r])
    assert all(not e["asserted"] and e["observed_at"] for r in ("REQUESTED_TOOL", "REQUESTED_DESTINATION") for e in by_rel[r])
    nodes = {n["node_key"]: n for n in g["nodes"]}
    # Only the linked resource is a node; the other listed one stays in the listing.
    assert f"AiCloudResource:{res[0]}" in nodes and f"AiCloudResource:{res[1]}" not in nodes
    for n in nodes.values():
        if n["label"] in ("AiComponent", "AiDocument", "AiCloudResource"):
            text = json.dumps(n["props"]).lower()
            assert n["data_label"] == "synthetic" and "sha256" not in text and "digest" not in text and "owner" not in text
    # A request the service denied is a request all the same: the edge says "requested", whatever the answer was.
    with tenant_a.conn() as c:
        denied = rows(c, """SELECT x.id FROM ai_destinations x WHERE x.external_id = 'recipient-unknown'""")[0]["id"]
    assert f"AiDestination:{denied}" in {e["dst_key"] for e in by_rel["REQUESTED_DESTINATION"]}
    # A second decision for the same pair queues nothing; the first for a new pair does.
    with tenant_a.conn() as c:
        c.exec_driver_sql("UPDATE outbox SET processed_at = now() WHERE topic = 'graph.project' AND processed_at IS NULL")
    waiting = "SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND processed_at IS NULL"
    with tenant_a.conn() as c:
        known_before = scalar(c, "SELECT 1 FROM ai_decisions WHERE agent_id = :a AND destination_ref = 'broker-known' LIMIT 1", a=agent["id"])
    with tenant_a.conn() as c:
        service.evaluate(c, tenant_a.id, None, "SHADOW", ProposalIn.model_validate(
            {**next(b for _, b, _ in demo.proposals() if b["request_id"] == "req-1"), "request_id": "req-again-1"}))
        assert scalar(c, waiting) == 0
        # A destination this agent never asked about before: the first request for the pair queues one projection.
        service.evaluate(c, tenant_a.id, None, "SHADOW", ProposalIn.model_validate(
            {**next(b for _, b, _ in demo.proposals() if b["request_id"] == "req-1"), "request_id": "req-new-pair", "destination_ref": "broker-known"}))
        assert scalar(c, waiting) == (0 if known_before else 1)
    # Withdrawing the link removes the resource from the graph.
    with tenant_a.conn() as c:
        link = str(scalar(c, "SELECT id FROM ai_cloud_links WHERE withdrawn_at IS NULL"))
        cloud.withdraw_link(c, tenant_a.id, tenant_a.users["analyst"], link)
        project_tenant(c, tenant_a.id)
    g = tenant_a.get("/graph/neighborhood", params={"node_key": f"AiAgent:{agent['id']}", "hops": 1}).json()
    assert not [n for n in g["nodes"] if n["label"] == "AiCloudResource"] and "STATED_LINK" not in {e["rel"] for e in g["edges"]}
    # Another tenant's graph holds none of it.
    other = tenant_b.get("/graph/neighborhood", params={"node_key": f"AiAgent:{agent['id']}"})
    assert other.status_code == 404 or other.json().get("nodes") == []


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
    # Added by owner decision of 2026-12-22: components, document records and what the agent asked decisions about.
    assert stats["entities"]["ai_component"] >= 1 and stats["entities"]["ai_document"] >= 1 and stats["entities"]["ai_cloud_resource"] == 0
    assert stats["relationships"]["ai_uses_component"] >= 1 and stats["relationships"]["ai_may_retrieve"] >= 1
    assert stats["relationships"]["ai_requested_tool"] >= 1 and stats["relationships"]["ai_requested_destination"] >= 1
    report = sem.validate_graph(g)
    assert report["conforms"] is True, report["results"][:3]
    q = {x["id"]: x["sparql"] for x in selfcheck.competency_questions()}
    assert selfcheck.answer(g, q["CQ-19"]) == [] and selfcheck.answer(g, q["CQ-18"])
    assert selfcheck.answer(g, q["CQ-20"])
    text = sem.serialize(g, "nt")
    assert "purpose" not in text.lower() and "manifest" not in text.lower()
    # No digest, supplier or source reference of a component or document, and no decision, run or event of its own.
    for kept_out in ("d" * 64, "5" * 64, "Fixture Supplier", "Fixture-1.0", "req-1", "run-42"):
        assert kept_out not in text, kept_out
    with tenant_b.conn() as c:                      # the other tenant's export holds none of it
        _, other = sem.build_graph(c, {"id": tenant_b.id, "slug": tenant_b.slug, "name": "Other tenant"})
    assert other["entities"]["ai_agent"] == 0 and other["relationships"]["ai_delegates_to"] == 0
