"""Rebuildable graph projection.

PostgreSQL domain tables are the source of truth. ``project_tenant`` computes the desired node
and edge set for one tenant (read through the tenant's RLS-scoped connection) and reconciles the
Neo4j projection with it, so replaying it any number of times (including after a worker crash)
yields the same graph without duplicates. Neo4j is never a source of truth.
See docs/decisions/0002-graph-projection-store.md.
"""
from typing import Any

from sqlalchemy import Connection

from packages.aigov.projected import COMPONENT_STATE, RESOURCE_LABEL
from packages.core.db import execute, jdump, plain, rows
from packages.core.hashing import sha256_json
from packages.detection.attack import RULE_TECHNIQUES
from packages.graph import store as gs
from packages.graph.store import (
    Q_DELETE_EDGES,
    Q_DELETE_NODES,
    Q_DELETE_ORPHANS,
    Q_DELETE_UNREFERENCED,
    Q_EDGE_STATE_OWNED,
    Q_EDGE_STATE_SHARED,
    Q_NODE_STATE_KEYS,
    Q_NODE_STATE_OWNED,
    Q_SET_LABEL,
    Q_STALE_VERSION,
    Q_UPSERT_EDGES,
    Q_UPSERT_NODES,
    GraphStore,
    get_store,
    safe_name,
)

PROJECTION_VERSION = "projection-3.6"
# Above this many assets a scoped projection is not worth it: project the whole tenant.
MAX_SCOPED_ASSETS = 500
# Reference nodes shared by many assets. They exist only while something points at them.
SHARED_LABELS = ("Vulnerability", "Technique", "Countermeasure")

NODE_QUERIES: dict[str, str] = {
    "Asset": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id, 'asset_type',
                asset_type, 'criticality', criticality, 'environment', environment, 'safety_class', safety_class,
                'internet_exposed', internet_exposed, 'source', provenance->>'source') AS props, id AS owner FROM assets""",
    "BusinessService": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id,
                'criticality', criticality, 'owner', owner, 'source', provenance->>'source') AS props, NULL::uuid AS owner
                FROM business_services""",
    "Identity": """SELECT id, coalesce(display_name, external_id) AS name, 'imported' AS data_label,
                jsonb_build_object('external_id', external_id, 'principal_type', principal_type,
                'source', provenance->>'source') AS props, NULL::uuid AS owner FROM identities""",
    "SoftwareComponent": """SELECT id, name || ' ' || coalesce(component_version, '') AS name,
                'imported' AS data_label, jsonb_build_object('vendor', vendor, 'product', product,
                'version', component_version, 'purl', purl, 'source', provenance->>'source') AS props, asset_id AS owner
                FROM software_components WHERE removed_at IS NULL""",
    "VulnerabilityFinding": """SELECT f.id, v.external_id || ' (' || f.status || ')' AS name,
                'inferred' AS data_label, jsonb_build_object('status', f.status, 'match_basis', f.match_basis,
                'confidence', f.confidence, 'matcher', f.provenance->>'matcher_version') AS props, f.asset_id AS owner
                FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id""",
    "Alert": """SELECT id, title AS name, 'inferred' AS data_label, jsonb_build_object('rule',
                rule_id || '@' || rule_version, 'severity', severity, 'status', status, 'priority', priority)
                AS props, asset_id AS owner FROM alerts""",
    "Event": """SELECT e.id, e.event_class || ':' || coalesce(e.outcome, '') AS name, e.classification AS data_label,
                jsonb_build_object('event_id', e.event_id, 'source', e.source, 'observed_at', e.observed_at,
                'evidence_ref', e.evidence_ref) AS props, e.asset_id AS owner
                FROM events e WHERE e.id IN (SELECT event_id FROM alert_events)""",
    "Incident": """SELECT id, title AS name, 'imported' AS data_label, jsonb_build_object('status', status,
                'severity', severity) AS props, id AS owner FROM incidents""",
    "ActionPlan": """SELECT id, action_type || ' [' || state || ']' AS name, 'inferred' AS data_label,
                jsonb_build_object('state', state, 'mode', 'simulation-only') AS props, id AS owner FROM action_plans""",
    "Control": """SELECT id, control_ref || ' ' || title AS name, data_label, jsonb_build_object('framework',
                framework, 'framework_version', framework_version, 'control_ref', control_ref, 'owner', owner)
                AS props, id AS owner FROM controls""",
    "Obligation": """SELECT id, obligation_ref || ' ' || title AS name, data_label, jsonb_build_object('kind', kind,
                'obligation_version', obligation_version, 'jurisdiction', jurisdiction, 'applicability',
                applicability) AS props, id AS owner FROM obligations""",
    # Only evidence a reviewer accepted for a control. Whether it still counts depends on the date:
    # valid_until is a property, the current control status is not stored in the graph.
    "Evidence": """SELECT e.id, coalesce(e.description, e.uri) AS name, e.classification AS data_label,
                jsonb_build_object('sha256', e.sha256, 'collected_at', e.collected_at, 'valid_until', e.valid_until)
                AS props, e.id AS owner FROM evidence e WHERE e.id IN
                (SELECT evidence_id FROM control_evidence WHERE review_status = 'accepted')""",
    # AI inventory as the tenant declared it. Identifiers, states and limits only: no purpose text, no prompt,
    # no manifest content. Whether a delegation is usable now is decided per request, never read from the graph.
    "AiAgent": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id, 'status', status,
                'approval_state', approval_state, 'environment', environment, 'source', 'ai-inventory') AS props,
                NULL::uuid AS owner FROM ai_agents""",
    "AiTool": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id, 'status', status,
                'tool_version', tool_version, 'source', 'ai-inventory') AS props, NULL::uuid AS owner FROM ai_tools""",
    "AiDestination": """SELECT id, name, data_label, jsonb_build_object('external_id', external_id, 'status', status,
                'kind', kind, 'max_classification', max_classification, 'source', 'ai-inventory') AS props,
                NULL::uuid AS owner FROM ai_destinations""",
    "AiDelegation": """SELECT id, external_id AS name, data_label, jsonb_build_object('external_id', external_id,
                'classification_ceiling', classification_ceiling, 'starts_at', starts_at, 'expires_at', expires_at,
                'revoked', revoked_at IS NOT NULL, 'max_depth', max_depth, 'source', 'ai-inventory') AS props,
                NULL::uuid AS owner FROM ai_delegations""",
    # Added by owner decision of 2026-12-22. Identifiers, versions, states and labels only: no digest, no supplier or
    # provenance text, no source reference, no owner tag, no document body.
    "AiComponent": """SELECT id, name || ' ' || comp_version AS name, data_label, jsonb_build_object('external_id', external_id,
                'comp_version', comp_version, 'kind', kind, 'approval_state', """ + COMPONENT_STATE + """, 'source', 'ai-components') AS props,
                NULL::uuid AS owner FROM ai_components""",
    "AiDocument": """SELECT id, external_id || ' ' || doc_version AS name, data_label, jsonb_build_object('external_id', external_id,
                'doc_version', doc_version, 'classification', classification, 'trust_label', trust_label, 'status', status,
                'source', 'ai-documents') AS props, NULL::uuid AS owner FROM ai_documents""",
    # Only a listed resource that a person linked to an agent, while that link stands. The whole listing stays in
    # PostgreSQL; a resource nobody linked would be a node with no edge.
    "AiCloudResource": """SELECT r.id, """ + RESOURCE_LABEL + """ AS name, r.data_label, jsonb_build_object('provider', r.provider,
                'resource_type', r.resource_type, 'region', r.region, 'last_exported_at', r.last_exported_at,
                'source', 'cloud-listing') AS props, NULL::uuid AS owner FROM ai_cloud_resources r
                WHERE r.id IN (SELECT l.resource_id FROM ai_cloud_links l WHERE l.withdrawn_at IS NULL)""",
}

# (rel, src_label, dst_label, sql returning src, dst, confidence, asserted, observed_at, rule)
EDGE_QUERIES: list[tuple[str, str, str, str]] = [
    ("HOSTS", "Asset", "SoftwareComponent",
     "SELECT asset_id AS src, id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, asset_id AS owner "
     "FROM software_components WHERE removed_at IS NULL"),
    ("HAS_FINDING", "Asset", "VulnerabilityFinding",
     "SELECT asset_id AS src, id AS dst, confidence, false AS asserted, last_seen AS observed_at, "
     "provenance->>'matcher_version' AS rule, asset_id AS owner FROM vulnerability_findings"),
    ("SUPPORTS", "Asset", "BusinessService",
     "SELECT asset_id AS src, service_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule, asset_id AS owner FROM asset_services"),
    ("DEPENDS_ON", "BusinessService", "BusinessService",
     "SELECT service_id AS src, depends_on_id AS dst, confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule, NULL::uuid AS owner, redundant, dependency_type FROM service_dependencies"),
    ("AUTHORIZED_FOR", "Identity", "Asset",
     "SELECT identity_id AS src, asset_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule, asset_id AS owner FROM identity_assets"),
    ("OBSERVED_ON", "Event", "Asset",
     "SELECT e.id AS src, e.asset_id AS dst, 1.0 AS confidence, true AS asserted, e.observed_at, NULL AS rule, e.asset_id AS owner "
     "FROM events e WHERE e.id IN (SELECT event_id FROM alert_events)"),
    ("DERIVED_FROM", "Alert", "Event",
     "SELECT ae.alert_id AS src, ae.event_id AS dst, 1.0 AS confidence, false AS asserted, ae.created_at AS observed_at, "
     "a.rule_id || '@' || a.rule_version AS rule, a.asset_id AS owner FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id"),
    ("DERIVED_FROM", "Alert", "VulnerabilityFinding",
     "SELECT id AS src, finding_id AS dst, 1.0 AS confidence, false AS asserted, created_at AS observed_at, "
     "rule_id || '@' || rule_version AS rule, asset_id AS owner FROM alerts WHERE finding_id IS NOT NULL"),
    ("RAISED_ON", "Alert", "Asset",
     "SELECT id AS src, asset_id AS dst, 1.0 AS confidence, false AS asserted, created_at AS observed_at, "
     "rule_id || '@' || rule_version AS rule, asset_id AS owner FROM alerts"),
    ("CONTAINS", "Incident", "Alert",
     "SELECT ia.incident_id AS src, ia.alert_id AS dst, 1.0 AS confidence, true AS asserted, ia.created_at AS observed_at, "
     "NULL AS rule, ia.incident_id AS owner FROM incident_alerts ia"),
    ("TARGETS", "ActionPlan", "Asset",
     "SELECT p.id AS src, (t.value)::uuid AS dst, 1.0 AS confidence, true AS asserted, p.created_at AS observed_at, "
     "NULL AS rule, p.id AS owner FROM action_plans p, jsonb_array_elements_text(p.target_asset_ids) t "
     "WHERE (t.value)::uuid IN (SELECT id FROM assets)"),
    ("REQUIRES", "Obligation", "Control",
     "SELECT obligation_id AS src, control_id AS dst, 1.0 AS confidence, true AS asserted, reviewed_at AS observed_at, "
     "NULL AS rule, obligation_id AS owner FROM obligation_controls WHERE mapping_status = 'reviewed'"),
    ("APPLIES_TO", "Control", "Asset",
     "SELECT control_id AS src, asset_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, "
     "NULL AS rule, control_id AS owner FROM control_assets"),
    ("SUPPORTS", "Evidence", "Control",
     "SELECT evidence_id AS src, control_id AS dst, 1.0 AS confidence, true AS asserted, reviewed_at AS observed_at, "
     "NULL AS rule, control_id AS owner FROM control_evidence WHERE review_status = 'accepted' AND result = 'pass'"),
    ("CONTRADICTS", "Evidence", "Control",
     "SELECT evidence_id AS src, control_id AS dst, 1.0 AS confidence, true AS asserted, reviewed_at AS observed_at, "
     "NULL AS rule, control_id AS owner FROM control_evidence WHERE review_status = 'accepted' AND result = 'fail'"),
    # AI inventory: every edge below is the tenant's declaration (asserted), not something seen happening.
    ("RUNS_ON", "AiAgent", "Asset",
     "SELECT id AS src, asset_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_agents WHERE asset_id IS NOT NULL"),
    ("ACTS_AS", "AiAgent", "Identity",
     "SELECT id AS src, identity_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_agents WHERE identity_id IS NOT NULL"),
    ("DELEGATES_TO", "AiDelegation", "AiAgent",
     "SELECT id AS src, agent_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_delegations"),
    ("DELEGATED_BY", "AiDelegation", "Identity",
     "SELECT id AS src, delegator_identity_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_delegations WHERE delegator_identity_id IS NOT NULL"),
    ("NARROWS", "AiDelegation", "AiDelegation",
     "SELECT id AS src, parent_id AS dst, 1.0 AS confidence, true AS asserted, created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_delegations WHERE parent_id IS NOT NULL"),
    ("PERMITS_TOOL", "AiDelegation", "AiTool",
     "SELECT d.id AS src, t.id AS dst, 1.0 AS confidence, true AS asserted, d.created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_delegations d JOIN ai_tools t ON jsonb_exists(d.allowed_tools, t.external_id)"),
    ("PERMITS_DESTINATION", "AiDelegation", "AiDestination",
     "SELECT d.id AS src, x.id AS dst, 1.0 AS confidence, true AS asserted, d.created_at AS observed_at, NULL AS rule, NULL::uuid AS owner FROM ai_delegations d JOIN ai_destinations x ON jsonb_exists(d.destination_refs, x.external_id)"),
    # What an imported component document or document record names for an agent: declared, not seen.
    ("USES_COMPONENT", "AiAgent", "AiComponent",
     "SELECT a.id AS src, c.id AS dst, 1.0 AS confidence, true AS asserted, c.created_at AS observed_at, NULL AS rule, NULL::uuid AS owner "
     "FROM ai_components c JOIN ai_agents a ON jsonb_exists(c.used_by_agents, a.external_id)"),
    ("MAY_RETRIEVE", "AiAgent", "AiDocument",
     "SELECT a.id AS src, d.id AS dst, 1.0 AS confidence, true AS asserted, d.created_at AS observed_at, NULL AS rule, NULL::uuid AS owner "
     "FROM ai_documents d JOIN ai_agents a ON jsonb_exists(d.allowed_agents, a.external_id)"),
    # One person's statement that the agent runs on, or uses, the listed resource. Not observed, not checked.
    ("STATED_LINK", "AiCloudResource", "AiAgent",
     "SELECT resource_id AS src, agent_id AS dst, 1.0 AS confidence, true AS asserted, min(created_at) AS observed_at, NULL AS rule, "
     "NULL::uuid AS owner FROM ai_cloud_links WHERE withdrawn_at IS NULL GROUP BY resource_id, agent_id"),
    # The only AI edges that are not declarations: derived from stored decisions (asserted = false). An edge says the
    # agent asked this service for a decision about the tool version or destination at least once, whatever the
    # answer was. It does not say the tool was called or that anything was sent. No decision is a node, and the edge
    # carries no count: it changes only when a pair is requested for the first time.
    # Driven from the decisions (one index scan and a grouping), never from every agent and tool pair.
    ("REQUESTED_TOOL", "AiAgent", "AiTool",
     "SELECT q.agent_id AS src, t.id AS dst, 1.0 AS confidence, false AS asserted, q.first_at AS observed_at, "
     "'ai-decisions-requested' AS rule, NULL::uuid AS owner FROM (SELECT agent_id, tool_ref, tool_version, min(decided_at) AS first_at "
     "FROM ai_decisions WHERE agent_id IS NOT NULL GROUP BY agent_id, tool_ref, tool_version) q "
     "JOIN ai_tools t ON t.external_id = q.tool_ref AND t.tool_version = q.tool_version"),
    ("REQUESTED_DESTINATION", "AiAgent", "AiDestination",
     "SELECT q.agent_id AS src, x.id AS dst, 1.0 AS confidence, false AS asserted, q.first_at AS observed_at, "
     "'ai-decisions-requested' AS rule, NULL::uuid AS owner FROM (SELECT agent_id, destination_ref, min(decided_at) AS first_at "
     "FROM ai_decisions WHERE agent_id IS NOT NULL AND destination_ref IS NOT NULL GROUP BY agent_id, destination_ref) q "
     "JOIN ai_destinations x ON x.external_id = q.destination_ref"),
]


NODE_LABELS = {*NODE_QUERIES, "Vulnerability", "Technique", "Countermeasure"}
EDGE_TYPES = {rel for rel, *_ in EDGE_QUERIES} | {"REFERENCES", "INDICATES", "COUNTERS", "IMPLEMENTS"}


def _scoped(sql: str, owners: list[str] | None) -> str:
    """Every source query returns an ``owner`` column: the id of the record a row belongs to, or
    NULL for rows that belong to the tenant as a whole. The owner is an asset (the asset itself, its
    components, findings, alerts and their events) or one case, plan, control, obligation or piece of
    evidence (that record's node and the relationships its own table rows state). Scoping is a filter
    on that column, nothing else."""
    return sql if owners is None else f"SELECT * FROM ({sql}) q WHERE q.owner = ANY(CAST(:owners AS uuid[]))"


class _Hashed(dict):  # type: ignore[type-arg]
    """A dict that keeps ``row(key, value)["state"]`` instead of the value it is given."""

    def __init__(self, row: Any):
        super().__init__()
        self.row = row

    def __setitem__(self, key: Any, value: Any) -> None:
        super().__setitem__(key, self.row(key, value)["state"])


def _desired(conn: Connection, owners: list[str] | None = None, store: GraphStore | None = None,
             tenant_id: str | None = None, states_only: bool = False) -> tuple[dict[str, Any], dict[tuple[str, str, str], Any]]:
    """The nodes and edges the source tables imply. With ``owners`` (ids of assets and of other
    owning records), only what those own, plus the shared reference nodes their findings and alerts
    point at."""
    params: dict[str, Any] = {} if owners is None else {"owners": owners}
    asset_filter = "" if owners is None else " WHERE {col} = ANY(CAST(:owners AS uuid[]))"
    # With ``states_only`` each row is reduced to its state hash as it is read, so the full rows of a large
    # tenant are never held together (reconcile needs no more than the hash).
    nodes: dict[str, Any] = _Hashed(_node_row) if states_only else {}
    for label, sql in NODE_QUERIES.items():
        if owners is not None and "NULL::uuid AS owner" in sql:
            continue
        for r in rows(conn, _scoped(sql, owners), **params):
            props = {**(r["props"] or {}), "name": r["name"]}
            nodes[f"{label}:{r['id']}"] = {"label": label, "ref_id": str(r["id"]), "namespace": "tenant",
                                           "props": props, "data_label": r["data_label"],
                                           "owner": str(r["owner"]) if r["owner"] else None}
    # Public / synthetic reference vulnerabilities referenced by this tenant's findings.
    for r in rows(conn, """SELECT DISTINCT v.id, v.external_id, v.namespace, v.title, v.kev_listed, v.cvss_score,
                                  d.source_id, d.dataset_version, d.retrieved_at
                           FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                           LEFT JOIN reference_datasets d ON d.id = v.dataset_id"""
                      + asset_filter.format(col="f.asset_id"), **params):
        nodes[f"Vulnerability:{r['external_id']}"] = {
            "label": "Vulnerability", "ref_id": str(r["id"]), "namespace": r["namespace"],
            "data_label": r["namespace"], "owner": None,
            "props": {"name": r["external_id"], "title": r["title"], "kev_listed": r["kev_listed"],
                      "cvss_score": r["cvss_score"], "source": r["source_id"],
                      "dataset_version": r["dataset_version"], "retrieved_at": r["retrieved_at"]}}
    edges: dict[tuple[str, str, str], Any] = _Hashed(_edge_row) if states_only else {}
    for rel, sl, dl, sql in EDGE_QUERIES:
        if owners is not None and "NULL::uuid AS owner" in sql:
            continue
        for r in rows(conn, _scoped(sql, owners), **params):
            edges[(f"{sl}:{r['src']}", rel, f"{dl}:{r['dst']}")] = r
    for r in rows(conn, """SELECT f.id AS src, v.external_id AS dst, f.last_seen AS observed_at, f.asset_id AS owner
                           FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id"""
                      + asset_filter.format(col="f.asset_id"), **params):
        edges[(f"VulnerabilityFinding:{r['src']}", "REFERENCES", f"Vulnerability:{r['dst']}")] = {
            "confidence": 1.0, "asserted": True, "observed_at": r["observed_at"], "rule": None, "owner": r["owner"]}
    # Public ATT&CK techniques that this tenant's alerts map to (through the rule's own mapping), and the
    # D3FEND countermeasures published for them. Reference data only: it says nothing about deployment.
    wanted: set[str] = set()
    for a in rows(conn, "SELECT id, rule_id, rule_version, created_at, asset_id FROM alerts"
                  + asset_filter.format(col="asset_id"), **params):
        for attack_id in RULE_TECHNIQUES.get(a["rule_id"], ()):
            wanted.add(attack_id)
            edges[(f"Alert:{a['id']}", "INDICATES", f"Technique:{attack_id}")] = {
                "confidence": 1.0, "asserted": False, "observed_at": a["created_at"],
                "rule": f"{a['rule_id']}@{a['rule_version']}", "owner": a["asset_id"]}
    for t in rows(conn, """SELECT t.id, t.external_id, t.name, t.tactics, t.url, t.attack_version, d.retrieved_at
                           FROM techniques t LEFT JOIN reference_datasets d ON d.id = t.dataset_id
                           WHERE t.external_id = ANY(:w)""", w=sorted(wanted)):
        nodes[f"Technique:{t['external_id']}"] = {
            "label": "Technique", "ref_id": str(t["id"]), "namespace": "public", "data_label": "public", "owner": None,
            "props": {"name": f"{t['external_id']} {t['name']}", "tactics": t["tactics"], "url": t["url"],
                      "source": "mitre-attack", "dataset_version": t["attack_version"],
                      "retrieved_at": t["retrieved_at"]}}
    def countermeasure(c: dict[str, Any]) -> str:
        key = f"Countermeasure:{c['external_id']}"
        nodes[key] = {"label": "Countermeasure", "ref_id": str(c["id"]), "namespace": "public", "data_label": "public",
                      "owner": None,
                      "props": {"name": f"{c['external_id']} {c['label']}", "tactic": c["tactic"], "source": "mitre-d3fend"}}
        return key

    for c in rows(conn, """SELECT DISTINCT c.id, c.external_id, c.label, c.tactic, tc.attack_id
                           FROM technique_countermeasures tc JOIN countermeasures c ON c.id = tc.countermeasure_id
                           WHERE tc.attack_id = ANY(:w)""", w=sorted(wanted)):
        edges[(countermeasure(c), "COUNTERS", f"Technique:{c['attack_id']}")] = {
            "confidence": 1.0, "asserted": True, "observed_at": None, "rule": None, "owner": None}
    # A control the tenant says is meant to implement a countermeasure (links a second person accepted).
    # It states intent. Whether the control is met is not in the graph: that is derived from evidence.
    for c in rows(conn, """SELECT c.id, c.external_id, c.label, c.tactic, cc.control_id, cc.reviewed_at
                           FROM control_countermeasures cc JOIN countermeasures c ON c.id = cc.countermeasure_id
                           WHERE cc.review_status = 'accepted'""" + ("" if owners is None else
                                                                     " AND cc.control_id = ANY(CAST(:owners AS uuid[]))"),
                  **params):
        edges[(f"Control:{c['control_id']}", "IMPLEMENTS", countermeasure(c))] = {
            "confidence": 1.0, "asserted": True, "observed_at": c["reviewed_at"], "rule": None, "owner": c["control_id"]}
    # Drop edges whose endpoints are not projected (keeps the projection internally consistent). In a
    # scoped run the other end may be a node outside the scope: ask the graph whether it is there.
    known = set(nodes)
    if owners is not None and store is not None:
        outside = sorted({k for s, _, d in edges for k in (s, d)} - known)
        known |= {r["node_key"] for c in _chunks(outside)
                  for r in store.read(str(tenant_id), Q_NODE_STATE_KEYS, keys=c)}
    edges = {k: v for k, v in edges.items() if k[0] in known and k[2] in known}
    return nodes, edges


def _node_row(key: str, n: dict[str, Any]) -> dict[str, Any]:
    props = plain(n["props"])
    row = {"node_key": key, "label": n["label"], "ref_id": n["ref_id"], "namespace": n["namespace"],
           "data_label": n["data_label"], "name": str(props.get("name") or ""), "props_json": jdump(props),
           "owner": n["owner"], "status": props.get("status"),
           "projection_version": PROJECTION_VERSION}
    return {**row, "state": sha256_json(row)}


def _edge_row(key: tuple[str, str, str], e: dict[str, Any]) -> dict[str, Any]:
    src, rel, dst = key
    observed = e["observed_at"].isoformat() if e["observed_at"] is not None else None
    row = {"src_key": src, "rel": rel, "dst_key": dst, "observed_at": observed, "confidence": float(e["confidence"]),
           "asserted": bool(e["asserted"]), "rule": e.get("rule"), "owner": str(e["owner"]) if e.get("owner") else None,
           "redundant": e.get("redundant"), "dependency_type": e.get("dependency_type"),
           "status": "asserted" if e["asserted"] else "inferred", "projection_version": PROJECTION_VERSION}
    return {**row, "state": sha256_json(row)}


def _node_rows(nodes: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {key: _node_row(key, n) for key, n in nodes.items()}


def _edge_rows(edges: dict[tuple[str, str, str], dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {key: _edge_row(key, e) for key, e in edges.items()}


# A difference up to this many rows is written atomically; above it, in transactions of BATCH_ROWS.
ATOMIC_ROWS = 5000
BATCH_ROWS = 2000
# Sessions a batched write uses for its additions (owner decision D-12). None reads the setting; 1 is one session, in one order.
WRITE_SESSIONS: int | None = None


def _write_sessions() -> int:
    if WRITE_SESSIONS is not None:
        return WRITE_SESSIONS
    from apps.api.settings import get_settings
    return get_settings().graph_write_sessions


def _chunks(items: list[Any], size: int = 5000) -> list[list[Any]]:
    return [items[i:i + size] for i in range(0, len(items), size)]


def _projected_pages(store: GraphStore, tenant_id: str) -> Any:
    """What Neo4j holds for the tenant, a page of nodes at a time with the edges that start at them."""
    after = ""
    while True:
        page = store.read(tenant_id, gs.Q_NODE_STATE_PAGE, after=after, n=gs.STATE_PAGE)
        if not page:
            return
        upto = page[-1]["node_key"]
        edges = store.read(tenant_id, gs.Q_EDGE_STATE_PAGE, after=after, upto=upto)
        yield ({r["node_key"]: r["state"] for r in page},
               {(r["src_key"], r["rel"], r["dst_key"]): r["state"] for r in edges})
        if len(page) < gs.STATE_PAGE:
            return
        after = upto


def _projected(store: GraphStore, tenant_id: str) -> tuple[dict[str, Any], dict[tuple[str, str, str], Any]]:
    have_nodes: dict[str, Any] = {}
    have_edges: dict[tuple[str, str, str], Any] = {}
    for n, e in _projected_pages(store, tenant_id):
        have_nodes.update(n)
        have_edges.update(e)
    return have_nodes, have_edges


def _edge_keys(found: list[dict[str, Any]]) -> dict[tuple[str, str, str], Any]:
    return {(r["src_key"], r["rel"], r["dst_key"]): r["state"] for r in found}


def project_tenant(conn: Connection, tenant_id: str, store: GraphStore | None = None,
                   asset_ids: list[str] | None = None) -> dict[str, Any]:
    """Reconcile the Neo4j projection with the PostgreSQL source tables for one tenant.

    Only rows that differ are written. Up to ``ATOMIC_ROWS`` changed rows go in one Neo4j transaction.
    A larger difference (a first projection, a rebuild) is written in bounded transactions, additions
    before removals, because one transaction over a large tenant exceeds Neo4j's transaction memory;
    while it runs, and after a stop part-way, the graph can hold both old and new rows, which
    ``reconcile`` reports. The operation is idempotent, so a crash on either side (Neo4j write, or the
    PostgreSQL commit that acknowledges the outbox message) is repaired by replaying it.

    With ``asset_ids`` only what those records own is read and compared, so the cost follows the
    size of the change. Despite the name the ids may be assets, incidents, plans, controls,
    obligations or evidence: whatever a source query returns as ``owner``. That is only correct when
    every changed row is owned by one of them; services, identities and their dependencies have no
    owner and need the whole-tenant run."""
    store = store or get_store()
    # One projection per tenant at a time: two workers computing a difference against the same graph
    # at once would each write what the other already wrote. Held until this transaction ends.
    execute(conn, "SELECT pg_advisory_xact_lock(hashtextextended('graph.project:' || :t, 0))", t=tenant_id)
    owners = sorted({str(a) for a in asset_ids}) if asset_ids else None
    # A graph written by an older projection version has no owners to select by: rebuild it whole.
    if owners is not None and (len(owners) > MAX_SCOPED_ASSETS
                               or store.read(tenant_id, Q_STALE_VERSION, v=PROJECTION_VERSION)):
        owners = None
    desired_nodes, desired_edges = _desired(conn, owners, store, tenant_id)
    nodes, edges = _node_rows(desired_nodes), _edge_rows(desired_edges)
    if owners is None:
        have_nodes, have_edges = _projected(store, tenant_id)
        stale_edge_keys, stale_nodes = have_edges.keys() - edges.keys(), list(have_nodes.keys() - nodes.keys())
    else:
        owned_nodes = {r["node_key"]: r["state"] for r in store.read(tenant_id, Q_NODE_STATE_OWNED, owners=owners)}
        owned_edges = _edge_keys(store.read(tenant_id, Q_EDGE_STATE_OWNED, owners=owners))
        # Shared reference nodes and their edges are compared but never removed here: another asset
        # may still need them. Those nothing points at any more are removed at the end.
        shared = sorted(k for k, n in nodes.items() if n["owner"] is None)
        have_nodes = {**owned_nodes, **{r["node_key"]: r["state"] for c in _chunks(shared)
                                        for r in store.read(tenant_id, Q_NODE_STATE_KEYS, keys=c)}}
        have_edges = {**owned_edges, **{k: v for c in _chunks(shared)
                                        for k, v in _edge_keys(store.read(tenant_id, Q_EDGE_STATE_SHARED, keys=c)).items()}}
        stale_edge_keys, stale_nodes = owned_edges.keys() - edges.keys(), list(owned_nodes.keys() - nodes.keys())
    new_nodes = [n for k, n in nodes.items() if have_nodes.get(k) != n["state"]]
    new_edges = [e for k, e in edges.items() if have_edges.get(k) != e["state"]]
    stale_edges = [{"src_key": s, "rel": r, "dst_key": d} for s, r, d in stale_edge_keys]
    changed = len(new_nodes) + len(new_edges) + len(stale_edges) + len(stale_nodes)
    batched = changed > ATOMIC_ROWS
    size = BATCH_ROWS if batched else 5000
    removals: list[tuple[str, dict[str, Any]]] = []
    removals += [(Q_DELETE_EDGES, {"rows": c}) for c in _chunks(stale_edges, size)]
    removals += [(Q_DELETE_NODES, {"keys": c}) for c in _chunks(stale_nodes, size)]
    node_groups: list[list[tuple[str, dict[str, Any]]]] = []
    for label in sorted({n["label"] for n in new_nodes}):
        # Rows and their label together, one label at a time, so a batch never leaves a node unlabelled.
        name = safe_name(label, NODE_LABELS)
        for c in _chunks([n for n in new_nodes if n["label"] == label], size):
            node_groups.append([(Q_UPSERT_NODES, {"rows": c}), (Q_SET_LABEL % (name, name), {"label": label})])
    edge_groups: list[list[tuple[str, dict[str, Any]]]] = []
    for rel in sorted({e["rel"] for e in new_edges}):
        template = Q_UPSERT_EDGES % safe_name(rel, EDGE_TYPES)
        edge_groups += [[(template, {"rows": c})] for c in _chunks([e for e in new_edges if e["rel"] == rel], size)]
    additions = [s for g in node_groups + edge_groups for s in g]
    cleanup: list[tuple[str, dict[str, Any]]] = []
    if owners is not None and (stale_edges or stale_nodes):
        # After the new edges exist. A vulnerability or technique goes when no finding or alert points
        # at it any more, whatever reference data still relates to it. Then the countermeasures that
        # are left with neither a technique nor a control.
        cleanup.append((Q_DELETE_UNREFERENCED, {"labels": ["Vulnerability", "Technique"]}))
        cleanup.append((Q_DELETE_ORPHANS, {"labels": ["Countermeasure"]}))
    transactions = second_pass = 0
    sessions = _write_sessions() if batched else 1
    if batched and sessions > 1 and additions:
        # Additions first, so a stop part-way never leaves less than the graph held before. Nodes over several
        # sessions, then edges over several sessions once every node exists, then removals in one session, in order.
        for groups in (node_groups, edge_groups):
            n, again = store.write_groups(tenant_id, groups, sessions)
            transactions, second_pass = transactions + n, second_pass + again
        transactions += store.write_each(tenant_id, removals + cleanup)
    elif batched:
        transactions = store.write_each(tenant_id, additions + removals + cleanup)
    elif removals or additions or cleanup:
        store.write_all(tenant_id, removals + additions + cleanup)
        transactions = 1
    return {"scope": "tenant" if owners is None else "assets", "assets": len(owners or []),
            "transactions": transactions, "write_sessions": sessions, "groups_written_again": second_pass,
            "nodes": len(nodes), "edges": len(edges), "nodes_written": len(new_nodes),
            "edges_written": len(new_edges), "nodes_deleted": len(stale_nodes), "edges_deleted": len(stale_edges)}


def reconcile(conn: Connection, tenant_id: str, store: GraphStore | None = None) -> dict[str, Any]:
    """Compare what the source tables imply with what Neo4j holds (read-only).

    The graph is read and compared a page at a time and not kept. What the source tables imply is reduced to
    one hash per node and edge as each source query is read."""
    nodes, edges = _desired(conn, states_only=True)
    have_n = have_e = stale_n = stale_e = changed = found_n = found_e = 0
    for page_nodes, page_edges in _projected_pages(store or get_store(), tenant_id):
        have_n += len(page_nodes)
        have_e += len(page_edges)
        for have, want, kind in ((page_nodes, nodes, "n"), (page_edges, edges, "e")):
            for k, state in have.items():
                w = want.get(k)
                if w is None:
                    stale_n, stale_e = stale_n + (kind == "n"), stale_e + (kind == "e")
                else:
                    found_n, found_e = found_n + (kind == "n"), found_e + (kind == "e")
                    changed += w != state
    missing_n, missing_e = len(nodes) - found_n, len(edges) - found_e
    return {"store": "neo4j", "source_nodes": len(nodes), "projected_nodes": have_n,
            "source_edges": len(edges), "projected_edges": have_e,
            "missing_nodes": missing_n, "stale_nodes": stale_n, "missing_edges": missing_e, "stale_edges": stale_e,
            "outdated": changed,
            "consistent": not (missing_n or missing_e or stale_n or stale_e or changed)}


def clear_tenant(tenant_id: str, store: GraphStore | None = None) -> None:
    """Remove one tenant's projection (used before a full rebuild and when a tenant is reset)."""
    (store or get_store()).delete_tenant(tenant_id)
