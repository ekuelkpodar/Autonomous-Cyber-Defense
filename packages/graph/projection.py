"""Rebuildable graph projection.

PostgreSQL domain tables are the source of truth. ``project_tenant`` computes the desired node
and edge set for one tenant and reconciles the projection tables by upsert + delete, so replaying
it any number of times (including after a worker crash) yields the same graph without duplicates.
The store is PostgreSQL in the MVP; see docs/decisions/0002-graph-projection-store.md.
"""
from typing import Any

from sqlalchemy import Connection

from packages.core.db import execute, execute_many, jdump, plain, rows

PROJECTION_VERSION = "projection-1.1"

NODE_QUERIES: dict[str, str] = {
    "Asset": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id, 'asset_type',
                asset_type, 'criticality', criticality, 'environment', environment, 'safety_class', safety_class,
                'internet_exposed', internet_exposed, 'source', provenance->>'source') AS props FROM assets""",
    "BusinessService": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id,
                'criticality', criticality, 'owner', owner, 'source', provenance->>'source') AS props
                FROM business_services""",
    "Identity": """SELECT id, coalesce(display_name, external_id) AS name, 'imported' AS data_label,
                jsonb_build_object('external_id', external_id, 'principal_type', principal_type,
                'source', provenance->>'source') AS props FROM identities""",
    "SoftwareComponent": """SELECT id, name || ' ' || coalesce(component_version, '') AS name,
                'imported' AS data_label, jsonb_build_object('vendor', vendor, 'product', product,
                'version', component_version, 'source', provenance->>'source') AS props FROM software_components""",
    "VulnerabilityFinding": """SELECT f.id, v.external_id || ' (' || f.status || ')' AS name,
                'inferred' AS data_label, jsonb_build_object('status', f.status, 'match_basis', f.match_basis,
                'confidence', f.confidence, 'matcher', f.provenance->>'matcher_version') AS props
                FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id""",
    "Alert": """SELECT id, title AS name, 'inferred' AS data_label, jsonb_build_object('rule',
                rule_id || '@' || rule_version, 'severity', severity, 'status', status, 'priority', priority)
                AS props FROM alerts""",
    "Event": """SELECT e.id, e.event_class || ':' || coalesce(e.outcome, '') AS name, e.classification AS data_label,
                jsonb_build_object('event_id', e.event_id, 'source', e.source, 'observed_at', e.observed_at,
                'evidence_ref', e.evidence_ref) AS props
                FROM events e WHERE e.id IN (SELECT event_id FROM alert_events)""",
    "Incident": """SELECT id, title AS name, 'imported' AS data_label, jsonb_build_object('status', status,
                'severity', severity) AS props FROM incidents""",
    "ActionPlan": """SELECT id, action_type || ' [' || state || ']' AS name, 'inferred' AS data_label,
                jsonb_build_object('state', state, 'mode', 'simulation-only') AS props FROM action_plans""",
}

# (rel, src_label, dst_label, sql returning src, dst, confidence, asserted, observed_at, rule)
EDGE_QUERIES: list[tuple[str, str, str, str]] = [
    ("HOSTS", "Asset", "SoftwareComponent",
     "SELECT asset_id AS src, id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule "
     "FROM software_components"),
    ("HAS_FINDING", "Asset", "VulnerabilityFinding",
     "SELECT asset_id AS src, id AS dst, confidence, false AS asserted, last_seen AS observed_at, "
     "provenance->>'matcher_version' AS rule FROM vulnerability_findings"),
    ("SUPPORTS", "Asset", "BusinessService",
     "SELECT asset_id AS src, service_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule FROM asset_services"),
    ("DEPENDS_ON", "BusinessService", "BusinessService",
     "SELECT service_id AS src, depends_on_id AS dst, confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule FROM service_dependencies"),
    ("AUTHORIZED_FOR", "Identity", "Asset",
     "SELECT identity_id AS src, asset_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule FROM identity_assets"),
    ("OBSERVED_ON", "Event", "Asset",
     "SELECT e.id AS src, e.asset_id AS dst, 1.0 AS confidence, true AS asserted, e.observed_at, NULL AS rule "
     "FROM events e WHERE e.id IN (SELECT event_id FROM alert_events)"),
    ("DERIVED_FROM", "Alert", "Event",
     "SELECT ae.alert_id AS src, ae.event_id AS dst, 1.0 AS confidence, false AS asserted, ae.created_at AS observed_at, "
     "a.rule_id || '@' || a.rule_version AS rule FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id"),
    ("DERIVED_FROM", "Alert", "VulnerabilityFinding",
     "SELECT id AS src, finding_id AS dst, 1.0 AS confidence, false AS asserted, created_at AS observed_at, "
     "rule_id || '@' || rule_version AS rule FROM alerts WHERE finding_id IS NOT NULL"),
    ("RAISED_ON", "Alert", "Asset",
     "SELECT id AS src, asset_id AS dst, 1.0 AS confidence, false AS asserted, created_at AS observed_at, "
     "rule_id || '@' || rule_version AS rule FROM alerts"),
    ("CONTAINS", "Incident", "Alert",
     "SELECT incident_id AS src, alert_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule FROM incident_alerts"),
    ("TARGETS", "ActionPlan", "Asset",
     "SELECT p.id AS src, (t.value)::uuid AS dst, 1.0 AS confidence, true AS asserted, p.created_at AS observed_at, "
     "NULL AS rule FROM action_plans p, jsonb_array_elements_text(p.target_asset_ids) t "
     "WHERE (t.value)::uuid IN (SELECT id FROM assets)"),
]


def _desired(conn: Connection) -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str, str], dict[str, Any]]]:
    nodes: dict[str, dict[str, Any]] = {}
    for label, sql in NODE_QUERIES.items():
        for r in rows(conn, sql):
            props = {**(r["props"] or {}), "name": r["name"]}
            nodes[f"{label}:{r['id']}"] = {"label": label, "ref_id": str(r["id"]), "namespace": "tenant",
                                           "props": props, "data_label": r["data_label"]}
    # Public / synthetic reference vulnerabilities referenced by this tenant's findings.
    for r in rows(conn, """SELECT DISTINCT v.id, v.external_id, v.namespace, v.title, v.kev_listed, v.cvss_score,
                                  d.source_id, d.dataset_version, d.retrieved_at
                           FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                           LEFT JOIN reference_datasets d ON d.id = v.dataset_id"""):
        nodes[f"Vulnerability:{r['external_id']}"] = {
            "label": "Vulnerability", "ref_id": str(r["id"]), "namespace": r["namespace"],
            "data_label": r["namespace"],
            "props": {"name": r["external_id"], "title": r["title"], "kev_listed": r["kev_listed"],
                      "cvss_score": r["cvss_score"], "source": r["source_id"],
                      "dataset_version": r["dataset_version"], "retrieved_at": r["retrieved_at"]}}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    for rel, sl, dl, sql in EDGE_QUERIES:
        for r in rows(conn, sql):
            edges[(f"{sl}:{r['src']}", rel, f"{dl}:{r['dst']}")] = r
    for r in rows(conn, """SELECT f.id AS src, v.external_id AS dst, f.last_seen AS observed_at
                           FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id"""):
        edges[(f"VulnerabilityFinding:{r['src']}", "REFERENCES", f"Vulnerability:{r['dst']}")] = {
            "confidence": 1.0, "asserted": True, "observed_at": r["observed_at"], "rule": None}
    # Drop edges whose endpoints are not projected (keeps the projection internally consistent).
    edges = {k: v for k, v in edges.items() if k[0] in nodes and k[2] in nodes}
    return nodes, edges


def project_tenant(conn: Connection, tenant_id: str) -> dict[str, int]:
    """Reconcile the projection with the source tables. Only rows that differ are written, so a
    replay with nothing changed performs no writes and a small change costs a small write."""
    nodes, edges = _desired(conn)
    have_nodes = {r["node_key"]: r for r in rows(conn, "SELECT node_key, props, data_label, namespace FROM graph_nodes")}
    node_params = []
    for key, n in nodes.items():
        props = plain(n["props"])
        cur = have_nodes.get(key)
        if cur and cur["props"] == props and cur["data_label"] == n["data_label"] and cur["namespace"] == n["namespace"]:
            continue
        node_params.append({"t": tenant_id, "k": key, "l": n["label"], "r": n["ref_id"], "ns": n["namespace"],
                            "p": jdump(props), "dl": n["data_label"],
                            "prov": jdump({"projection_version": PROJECTION_VERSION})})
    execute_many(conn, """
        INSERT INTO graph_nodes (tenant_id, node_key, label, ref_id, namespace, props, data_label, provenance)
        VALUES (:t, :k, :l, :r, :ns, CAST(:p AS jsonb), :dl, CAST(:prov AS jsonb))
        ON CONFLICT (tenant_id, node_key) DO UPDATE SET props = EXCLUDED.props,
           data_label = EXCLUDED.data_label, namespace = EXCLUDED.namespace, updated_at = now()""", node_params)

    def edge_state(e: dict[str, Any]) -> tuple[Any, ...]:
        return (float(e["confidence"]), e["observed_at"], bool(e["asserted"]), e.get("rule"))

    have_edges = {(r["src_key"], r["rel"], r["dst_key"]): (float(r["confidence"]), r["observed_at"], r["asserted"],
                                                           r["inference_rule_version"])
                  for r in rows(conn, "SELECT src_key, rel, dst_key, confidence, observed_at, asserted, "
                                      "inference_rule_version FROM graph_edges")}
    edge_params = [
        {"t": tenant_id, "s": src, "r": rel, "d": dst, "o": e["observed_at"], "c": e["confidence"], "a": e["asserted"],
         "rule": e.get("rule"), "prov": jdump({"projection_version": PROJECTION_VERSION,
                                               "status": "asserted" if e["asserted"] else "inferred"})}
        for (src, rel, dst), e in edges.items() if have_edges.get((src, rel, dst)) != edge_state(e)]
    execute_many(conn, """
        INSERT INTO graph_edges (tenant_id, src_key, rel, dst_key, observed_at, valid_from, confidence,
           asserted, inference_rule_version, provenance)
        VALUES (:t, :s, :r, :d, :o, :o, :c, :a, :rule, CAST(:prov AS jsonb))
        ON CONFLICT (tenant_id, src_key, rel, dst_key) DO UPDATE SET confidence = EXCLUDED.confidence,
           observed_at = EXCLUDED.observed_at, asserted = EXCLUDED.asserted,
           inference_rule_version = EXCLUDED.inference_rule_version, updated_at = now()""", edge_params)
    stale_edges = [f"{s}|{r}|{d}" for s, r, d in have_edges.keys() - edges.keys()]
    if stale_edges:
        execute(conn, "DELETE FROM graph_edges WHERE (src_key || '|' || rel || '|' || dst_key) = ANY(:k)", k=stale_edges)
    stale_nodes = list(have_nodes.keys() - nodes.keys())
    if stale_nodes:
        execute(conn, "DELETE FROM graph_nodes WHERE node_key = ANY(:k)", k=stale_nodes)
    return {"nodes": len(nodes), "edges": len(edges), "nodes_written": len(node_params),
            "edges_written": len(edge_params), "nodes_deleted": len(stale_nodes), "edges_deleted": len(stale_edges)}


def reconcile(conn: Connection) -> dict[str, Any]:
    """Compare what the source tables imply with what the projection holds."""
    nodes, edges = _desired(conn)
    have_n = {r["node_key"] for r in rows(conn, "SELECT node_key FROM graph_nodes")}
    have_e = {(r["src_key"], r["rel"], r["dst_key"]) for r in rows(conn, "SELECT src_key, rel, dst_key FROM graph_edges")}
    return {"source_nodes": len(nodes), "projected_nodes": len(have_n),
            "source_edges": len(edges), "projected_edges": len(have_e),
            "missing_nodes": len(set(nodes) - have_n), "stale_nodes": len(have_n - set(nodes)),
            "missing_edges": len(set(edges) - have_e), "stale_edges": len(have_e - set(edges)),
            "consistent": set(nodes) == have_n and set(edges) == have_e}
