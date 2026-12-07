"""Neo4j access for the graph projection. This is the ONLY module that talks to Neo4j.

Tenant isolation. Neo4j Community has one database and no row-level security, so isolation is
enforced here: every statement below is a fixed template, every node and relationship pattern
is bound to ``tenant_id: $t``, and no caller can supply Cypher. Labels and relationship types
cannot be query parameters, so they are checked against the projection's allowlists before
being placed in a template. Cross-tenant tests live in tests/test_isolation.py and
tests/test_risk_graph.py. See docs/decisions/0002-graph-projection-store.md.
"""
import re
import threading
from typing import Any

from neo4j import GraphDatabase, Query
from neo4j.exceptions import Neo4jError, ServiceUnavailable

_NAME = re.compile(r"[A-Za-z][A-Za-z_]{0,40}")
_drivers: dict[tuple[str, str], Any] = {}
_schema_ready: set[tuple[str, str]] = set()
_lock = threading.Lock()
GraphUnavailable = (ServiceUnavailable, Neo4jError, OSError)

SCHEMA = (
    "CREATE CONSTRAINT entity_uid IF NOT EXISTS FOR (n:Entity) REQUIRE n.uid IS UNIQUE",
    "CREATE INDEX entity_tenant_key IF NOT EXISTS FOR (n:Entity) ON (n.tenant_id, n.node_key)",
    "CREATE INDEX entity_tenant_label IF NOT EXISTS FOR (n:Entity) ON (n.tenant_id, n.label)",
)

Q_NODE_STATE = "MATCH (n:Entity {tenant_id: $t}) RETURN n.node_key AS node_key, n.state AS state"
Q_EDGE_STATE = ("MATCH (a:Entity {tenant_id: $t})-[r {tenant_id: $t}]->(b:Entity {tenant_id: $t}) "
                "RETURN a.node_key AS src_key, type(r) AS rel, b.node_key AS dst_key, r.state AS state")
Q_UPSERT_NODES = """UNWIND $rows AS row
MERGE (n:Entity {uid: $t + '|' + row.node_key, tenant_id: $t, node_key: row.node_key})
SET n = {uid: $t + '|' + row.node_key, tenant_id: $t, node_key: row.node_key, label: row.label, ref_id: row.ref_id,
         namespace: row.namespace, data_label: row.data_label, name: row.name, props_json: row.props_json,
         state: row.state, projection_version: row.projection_version}"""
Q_SET_LABEL = "MATCH (n:Entity {tenant_id: $t, label: $label}) WHERE NOT n:%s SET n:%s"
Q_UPSERT_EDGES = """UNWIND $rows AS row
MATCH (a:Entity {tenant_id: $t, node_key: row.src_key}), (b:Entity {tenant_id: $t, node_key: row.dst_key})
MERGE (a)-[r:%s {tenant_id: $t}]->(b)
SET r += {observed_at: row.observed_at, valid_from: row.observed_at, confidence: row.confidence, asserted: row.asserted,
          inference_rule_version: row.rule, status: row.status, state: row.state,
          projection_version: row.projection_version}"""
Q_DELETE_EDGES = """UNWIND $rows AS row
MATCH (a:Entity {tenant_id: $t, node_key: row.src_key})-[r {tenant_id: $t}]->(b:Entity {tenant_id: $t, node_key: row.dst_key})
WHERE type(r) = row.rel DELETE r"""
Q_DELETE_NODES = "MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key IN $keys DETACH DELETE n"
Q_DELETE_TENANT = "MATCH (n:Entity {tenant_id: $t}) DETACH DELETE n"
Q_NODE_EXISTS = "MATCH (n:Entity {tenant_id: $t, node_key: $k}) RETURN n.node_key AS node_key"
Q_FRONTIER = """MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key IN $f
MATCH (n)-[r {tenant_id: $t}]-(m:Entity {tenant_id: $t})
WHERE $rels IS NULL OR type(r) IN $rels
WITH DISTINCT r, startNode(r) AS a, endNode(r) AS b
RETURN a.node_key AS src_key, type(r) AS rel, b.node_key AS dst_key, r.confidence AS confidence,
       r.asserted AS asserted, r.observed_at AS observed_at, r.valid_from AS valid_from, null AS valid_to,
       r.inference_rule_version AS inference_rule_version,
       {projection_version: r.projection_version, status: r.status} AS provenance
ORDER BY src_key, rel, dst_key LIMIT $lim"""
Q_NODES = """MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key IN $keys
RETURN n.node_key AS node_key, n.label AS label, n.ref_id AS ref_id, n.namespace AS namespace,
       n.props_json AS props_json, n.data_label AS data_label ORDER BY node_key"""
Q_SEARCH = """MATCH (n:Entity {tenant_id: $t})
WHERE ($label IS NULL OR n.label = $label) AND ($q IS NULL OR toLower(n.name) CONTAINS toLower($q))
RETURN n.node_key AS node_key, n.label AS label, n.namespace AS namespace, n.data_label AS data_label,
       n.props_json AS props_json ORDER BY label, n.name, node_key LIMIT $lim"""
Q_COUNTS = ("MATCH (n:Entity {tenant_id: $t}) WITH count(n) AS nodes "
            "OPTIONAL MATCH (:Entity {tenant_id: $t})-[r {tenant_id: $t}]->(:Entity {tenant_id: $t}) "
            "RETURN nodes, count(r) AS edges")
TENANT_QUERIES = (Q_NODE_STATE, Q_EDGE_STATE, Q_UPSERT_NODES, Q_SET_LABEL, Q_UPSERT_EDGES, Q_DELETE_EDGES,
                  Q_DELETE_NODES, Q_DELETE_TENANT, Q_NODE_EXISTS, Q_FRONTIER, Q_NODES, Q_SEARCH, Q_COUNTS)


def safe_name(name: str, allowed: set[str]) -> str:
    """Labels and relationship types go into templates only if allowlisted and well-formed."""
    if name not in allowed or not _NAME.fullmatch(name):
        raise ValueError(f"graph label or relationship type not permitted: {name!r}")
    return name


class GraphStore:
    def __init__(self, uri: str, user: str, password: str):
        key = (uri, user)
        with _lock:
            if key not in _drivers:
                _drivers[key] = GraphDatabase.driver(uri, auth=(user, password), connection_timeout=5, notifications_min_severity="OFF",
                                                     max_transaction_retry_time=5)
        self.driver = _drivers[key]
        if key not in _schema_ready:
            with self.driver.session() as s:
                for stmt in SCHEMA:
                    s.run(stmt).consume()
            _schema_ready.add(key)

    def read(self, tenant_id: str, query: str, timeout_s: float | None = None, **params: Any) -> list[dict[str, Any]]:
        with self.driver.session() as s:
            return [dict(r) for r in s.run(Query(query, timeout=timeout_s), t=str(tenant_id), **params)]

    def write_all(self, tenant_id: str, statements: list[tuple[str, dict[str, Any]]]) -> None:
        """All statements commit together, or none do."""
        def work(tx: Any) -> None:
            for query, params in statements:
                tx.run(query, t=str(tenant_id), **params).consume()
        with self.driver.session() as s:
            s.execute_write(work)

    def ping(self) -> bool:
        with self.driver.session() as s:
            return s.run("RETURN 1 AS ok").single()["ok"] == 1


def get_store(settings: Any = None) -> GraphStore:
    if settings is None:
        from apps.api.settings import get_settings
        settings = get_settings()
    return GraphStore(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)


def delete_tenant_graph(tenant_id: str, settings: Any = None) -> None:
    get_store(settings).write_all(tenant_id, [(Q_DELETE_TENANT, {})])
