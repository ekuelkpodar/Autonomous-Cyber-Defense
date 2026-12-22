"""Neo4j access for the graph projection. This is the ONLY module that talks to Neo4j.

Tenant isolation. Neo4j Community has one database and no row-level security, so isolation is
enforced here: every statement below is a fixed template, every node and relationship pattern
is bound to ``tenant_id: $t``, and no caller can supply Cypher. Labels and relationship types
cannot be query parameters, so they are checked against the projection's allowlists before
being placed in a template. Cross-tenant tests live in tests/test_isolation.py and
tests/test_risk_graph.py. See docs/decisions/0002-graph-projection-store.md.
"""
import queue
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from neo4j import GraphDatabase, Query
from neo4j.exceptions import Neo4jError, ServiceUnavailable, TransientError

_NAME = re.compile(r"[A-Za-z][A-Za-z_]{0,40}")
_drivers: dict[tuple[str, str], Any] = {}
_schema_ready: set[tuple[str, str]] = set()
_lock = threading.Lock()
GraphUnavailable = (ServiceUnavailable, Neo4jError, OSError)

SCHEMA = (
    "CREATE CONSTRAINT entity_uid IF NOT EXISTS FOR (n:Entity) REQUIRE n.uid IS UNIQUE",
    "CREATE INDEX entity_tenant_key IF NOT EXISTS FOR (n:Entity) ON (n.tenant_id, n.node_key)",
    "CREATE INDEX entity_tenant_label IF NOT EXISTS FOR (n:Entity) ON (n.tenant_id, n.label)",
    "CREATE INDEX entity_tenant_owner IF NOT EXISTS FOR (n:Entity) ON (n.tenant_id, n.owner)",
)

Q_NODE_STATE = "MATCH (n:Entity {tenant_id: $t}) RETURN n.node_key AS node_key, n.state AS state"
Q_EDGE_STATE = ("MATCH (a:Entity {tenant_id: $t})-[r {tenant_id: $t}]->(b:Entity {tenant_id: $t}) "
                "RETURN a.node_key AS src_key, type(r) AS rel, b.node_key AS dst_key, r.state AS state")
# The same in pages by node key, so a large tenant's graph is never read as one result. An edge belongs to the
# page of its source node.
Q_NODE_STATE_PAGE = ("MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key > $after "
                     "RETURN n.node_key AS node_key, n.state AS state ORDER BY n.node_key LIMIT $n")
Q_EDGE_STATE_PAGE = ("MATCH (a:Entity {tenant_id: $t})-[r {tenant_id: $t}]->(b:Entity {tenant_id: $t}) "
                     "WHERE a.node_key > $after AND a.node_key <= $upto "
                     "RETURN a.node_key AS src_key, type(r) AS rel, b.node_key AS dst_key, r.state AS state")
STATE_PAGE = 5000
Q_UPSERT_NODES = """UNWIND $rows AS row
MERGE (n:Entity {uid: $t + '|' + row.node_key, tenant_id: $t, node_key: row.node_key})
SET n = {uid: $t + '|' + row.node_key, tenant_id: $t, node_key: row.node_key, label: row.label, ref_id: row.ref_id,
         namespace: row.namespace, data_label: row.data_label, name: row.name, props_json: row.props_json,
         state: row.state, projection_version: row.projection_version, owner: row.owner, status: row.status}"""
Q_SET_LABEL = "MATCH (n:Entity {tenant_id: $t, label: $label}) WHERE NOT n:%s SET n:%s"
Q_UPSERT_EDGES = """UNWIND $rows AS row
MATCH (a:Entity {tenant_id: $t, node_key: row.src_key}), (b:Entity {tenant_id: $t, node_key: row.dst_key})
MERGE (a)-[r:%s {tenant_id: $t}]->(b)
SET r += {observed_at: row.observed_at, valid_from: row.observed_at, confidence: row.confidence, asserted: row.asserted,
          inference_rule_version: row.rule, status: row.status, state: row.state,
          projection_version: row.projection_version, owner: row.owner, redundant: row.redundant,
          dependency_type: row.dependency_type}"""
Q_DELETE_EDGES = """UNWIND $rows AS row
MATCH (a:Entity {tenant_id: $t, node_key: row.src_key})-[r {tenant_id: $t}]->(b:Entity {tenant_id: $t, node_key: row.dst_key})
WHERE type(r) = row.rel DELETE r"""
Q_DELETE_NODES = "MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key IN $keys DETACH DELETE n"
# In bounded steps: one statement over a large tenant exceeds the transaction memory limit.
Q_DELETE_TENANT_BATCH = ("MATCH (n:Entity {tenant_id: $t}) WITH n LIMIT $n DETACH DELETE n "
                         "RETURN count(*) AS deleted")
DELETE_BATCH = 2000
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
# The same search for one label. The label is part of the pattern, so the (tenant_id, label) index is used; with
# "$label IS NULL OR ..." Neo4j read every node of the tenant to list the few of one kind.
Q_SEARCH_LABEL = """MATCH (n:Entity {tenant_id: $t, label: $label})
WHERE $q IS NULL OR toLower(n.name) CONTAINS toLower($q)
RETURN n.node_key AS node_key, n.label AS label, n.namespace AS namespace, n.data_label AS data_label,
       n.props_json AS props_json ORDER BY label, n.name, node_key LIMIT $lim"""
Q_COUNTS = ("MATCH (n:Entity {tenant_id: $t}) WITH count(n) AS nodes "
            "OPTIONAL MATCH (:Entity {tenant_id: $t})-[r {tenant_id: $t}]->(:Entity {tenant_id: $t}) "
            "RETURN nodes, count(r) AS edges")
# Scoped projection: the state of what some assets own, and of shared reference nodes by key.
_EDGE_STATE = "startNode(r).node_key AS src_key, type(r) AS rel, endNode(r).node_key AS dst_key, r.state AS state"
Q_NODE_STATE_OWNED = ("MATCH (n:Entity {tenant_id: $t}) WHERE n.owner IN $owners "
                      "RETURN n.node_key AS node_key, n.state AS state")
Q_EDGE_STATE_OWNED = f"""MATCH (n:Entity {{tenant_id: $t}}) WHERE n.owner IN $owners
MATCH (n)-[r {{tenant_id: $t}}]-(m:Entity {{tenant_id: $t}}) WHERE r.owner IN $owners
WITH DISTINCT r RETURN {_EDGE_STATE}"""
Q_NODE_STATE_KEYS = ("MATCH (n:Entity {tenant_id: $t}) WHERE n.node_key IN $keys "
                     "RETURN n.node_key AS node_key, n.state AS state")
Q_EDGE_STATE_SHARED = f"""MATCH (n:Entity {{tenant_id: $t}}) WHERE n.node_key IN $keys
MATCH (n)-[r {{tenant_id: $t}}]->(m:Entity {{tenant_id: $t}}) WHERE r.owner IS NULL
RETURN {_EDGE_STATE}"""
# A reference node is kept by what the tenant's own records say about it (relationships that have an
# owner), not by the relationships reference data has with other reference data.
Q_DELETE_UNREFERENCED = """MATCH (n:Entity {tenant_id: $t}) WHERE n.label IN $labels
AND NOT EXISTS { (n)-[r {tenant_id: $t}]-(m:Entity {tenant_id: $t}) WHERE r.owner IS NOT NULL } DETACH DELETE n"""
Q_DELETE_ORPHANS = """MATCH (n:Entity {tenant_id: $t}) WHERE n.label IN $labels
AND NOT EXISTS { (n)-[r {tenant_id: $t}]-(m:Entity {tenant_id: $t}) } DETACH DELETE n"""
Q_STALE_VERSION = ("MATCH (n:Entity {tenant_id: $t}) WHERE n.projection_version <> $v "
                   "RETURN n.node_key AS node_key LIMIT 1")
# Path queries. shortestPath() does not accept a property map on its relationship pattern, so the
# tenant is checked on every node and every relationship of the path in WHERE instead (PATH_GUARD).
# The upper bound of a variable-length pattern cannot be a parameter: it is the literal MAX_PATH_HOPS,
# and the caller's smaller bound is the parameter $h.
MAX_PATH_HOPS = 8
PATH_GUARD = "all(n IN nodes(p) WHERE n.tenant_id = $t) AND all(e IN relationships(p) WHERE e.tenant_id = $t)"
_STEPS = ("[e IN relationships(p) | {rel: type(e), confidence: e.confidence, asserted: e.asserted, "
          "redundant: e.redundant, src_key: startNode(e).node_key, dst_key: endNode(e).node_key}] AS steps")
# A dependency declared redundant is one the dependent service is said to survive losing.
HARD_ONLY = "all(e IN relationships(p) WHERE coalesce(e.redundant, false) = false)"
Q_SUPPORTED = """MATCH (a:Entity {tenant_id: $t, node_key: $k})-[r:SUPPORTS {tenant_id: $t}]->(s:Entity {tenant_id: $t})
RETURN s.node_key AS node_key, r.confidence AS confidence, r.asserted AS asserted ORDER BY node_key LIMIT $lim"""
Q_DEPENDENTS = f"""MATCH (x:Entity {{tenant_id: $t}}) WHERE x.node_key IN $roots
MATCH (d:Entity {{tenant_id: $t, label: 'BusinessService'}}) WHERE NOT d.node_key IN $roots
MATCH p = shortestPath((d)-[:DEPENDS_ON*..{MAX_PATH_HOPS}]->(x))
WHERE length(p) <= $h AND {PATH_GUARD} AND ($hard = false OR {HARD_ONLY})
RETURN d.node_key AS node_key, length(p) AS distance, [n IN nodes(p) | n.node_key] AS path, {_STEPS}
ORDER BY distance, node_key, path LIMIT $lim"""
# The other direction: the services a service declares it depends on, directly or indirectly.
Q_DEPENDENCIES = f"""MATCH (s:Entity {{tenant_id: $t, node_key: $k}})
MATCH (d:Entity {{tenant_id: $t, label: 'BusinessService'}}) WHERE d.node_key <> $k
MATCH p = shortestPath((s)-[:DEPENDS_ON*..{MAX_PATH_HOPS}]->(d))
WHERE length(p) <= $h AND {PATH_GUARD}
RETURN d.node_key AS node_key, length(p) AS distance, [n IN nodes(p) | n.node_key] AS path, {_STEPS}
ORDER BY distance, node_key, path LIMIT $lim"""
# What sits on those services, and what is open or authorized on it. One hop each, tenant on every pattern.
Q_SUPPORTING_ASSETS = """MATCH (a:Entity {tenant_id: $t, label: 'Asset'})-[r:SUPPORTS {tenant_id: $t}]->(s:Entity {tenant_id: $t})
WHERE s.node_key IN $keys
RETURN a.node_key AS asset_key, s.node_key AS service_key ORDER BY asset_key, service_key LIMIT $lim"""
Q_ASSET_OPEN_FINDINGS = """MATCH (a:Entity {tenant_id: $t})-[r:HAS_FINDING {tenant_id: $t}]->(f:Entity {tenant_id: $t, status: 'open'})
WHERE a.node_key IN $keys
OPTIONAL MATCH (f)-[r2:REFERENCES {tenant_id: $t}]->(v:Entity {tenant_id: $t})
RETURN a.node_key AS asset_key, f.node_key AS node_key, v.name AS vulnerability, v.props_json AS vulnerability_props,
       r.confidence AS confidence ORDER BY asset_key, vulnerability, node_key LIMIT $lim"""
Q_ASSET_OPEN_ALERTS = """MATCH (al:Entity {tenant_id: $t, label: 'Alert'})-[r:RAISED_ON {tenant_id: $t}]->(a:Entity {tenant_id: $t})
WHERE a.node_key IN $keys AND al.status <> 'closed'
RETURN a.node_key AS asset_key, al.node_key AS node_key, al.name AS name, al.status AS status
ORDER BY asset_key, name, node_key LIMIT $lim"""
Q_ASSET_IDENTITIES = """MATCH (i:Entity {tenant_id: $t, label: 'Identity'})-[r:AUTHORIZED_FOR {tenant_id: $t}]->(a:Entity {tenant_id: $t})
WHERE a.node_key IN $keys
RETURN a.node_key AS asset_key, i.node_key AS node_key, i.name AS name ORDER BY asset_key, name, node_key LIMIT $lim"""
Q_PATHS = f"""MATCH (a:Entity {{tenant_id: $t, node_key: $src}}), (b:Entity {{tenant_id: $t, node_key: $dst}})
MATCH p = allShortestPaths((a)-[:SUPPORTS|DEPENDS_ON*..{MAX_PATH_HOPS}]->(b))
WHERE length(p) <= $h AND {PATH_GUARD}
RETURN [n IN nodes(p) | n.node_key] AS path, {_STEPS}
ORDER BY path LIMIT $lim"""
PATH_QUERIES = (Q_DEPENDENTS, Q_DEPENDENCIES, Q_PATHS)
TENANT_QUERIES = (Q_SUPPORTED, Q_DEPENDENTS, Q_DEPENDENCIES, Q_PATHS, Q_SUPPORTING_ASSETS, Q_ASSET_OPEN_FINDINGS,
                  Q_ASSET_OPEN_ALERTS, Q_ASSET_IDENTITIES, Q_NODE_STATE_OWNED, Q_EDGE_STATE_OWNED, Q_NODE_STATE_KEYS,
                  Q_EDGE_STATE_SHARED, Q_DELETE_ORPHANS, Q_STALE_VERSION, Q_NODE_STATE, Q_EDGE_STATE, Q_NODE_STATE_PAGE,
                  Q_EDGE_STATE_PAGE, Q_UPSERT_NODES,
                  Q_SET_LABEL, Q_UPSERT_EDGES, Q_DELETE_EDGES,
                  Q_DELETE_NODES, Q_DELETE_UNREFERENCED, Q_DELETE_TENANT_BATCH, Q_NODE_EXISTS, Q_FRONTIER, Q_NODES, Q_SEARCH,
                  Q_SEARCH_LABEL, Q_COUNTS)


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

    def write_each(self, tenant_id: str, statements: list[tuple[str, dict[str, Any]]]) -> int:
        """Each statement commits by itself, in order. For writes too large for one transaction; the
        caller must order them so that a stop part-way is repaired by running the whole list again."""
        with self.driver.session() as s:
            for query, params in statements:
                s.execute_write(lambda tx, q=query, p=params: tx.run(q, t=str(tenant_id), **p).consume())
        return len(statements)

    def write_groups(self, tenant_id: str, groups: list[list[tuple[str, dict[str, Any]]]], sessions: int) -> tuple[int, int]:
        """Write groups of statements over up to ``sessions`` sessions at once (owner decision D-12). Each statement commits
        by itself; the statements of one group run in order in one session, and groups run in no fixed order, so
        every group must be idempotent and independent of the others. A group that Neo4j refuses after the
        driver's own retries with a transient error (a lock wait between sessions) is written again afterwards in one
        session, in order. Any other error stops the write: the other sessions finish the group they are on and take no more.
        Returns the number of committed statements and the number of groups that needed that second pass."""
        if not groups:
            return 0, 0
        pending: queue.SimpleQueue[list[tuple[str, dict[str, Any]]]] = queue.SimpleQueue()
        for g in groups:
            pending.put(g)
        again: list[list[tuple[str, dict[str, Any]]]] = []
        done = [0]
        stop = threading.Event()

        def worker() -> None:
            with self.driver.session() as s:
                while not stop.is_set():
                    try:
                        group = pending.get_nowait()
                    except queue.Empty:
                        return
                    try:
                        for query, params in group:
                            s.execute_write(lambda tx, q=query, p=params: tx.run(q, t=str(tenant_id), **p).consume())
                            with _lock:
                                done[0] += 1
                    except TransientError:
                        with _lock:
                            again.append(group)
                    except BaseException:
                        stop.set()
                        raise

        n = max(1, min(sessions, len(groups)))
        with ThreadPoolExecutor(max_workers=n, thread_name_prefix="graph-write") as pool:
            for f in [pool.submit(worker) for _ in range(n)]:
                f.result()  # anything other than a refused statement stops the write
        for group in again:
            done[0] += self.write_each(tenant_id, group)
        return done[0], len(again)

    def delete_tenant(self, tenant_id: str) -> int:
        """Remove every node of one tenant in bounded transactions. Returns the number removed."""
        total = 0
        with self.driver.session() as s:
            while True:
                n = s.execute_write(lambda tx: tx.run(Q_DELETE_TENANT_BATCH, t=str(tenant_id),
                                                      n=DELETE_BATCH).single()["deleted"])
                total += n
                if n < DELETE_BATCH:
                    return total

    def ping(self) -> bool:
        with self.driver.session() as s:
            return s.run("RETURN 1 AS ok").single()["ok"] == 1


def get_store(settings: Any = None) -> GraphStore:
    if settings is None:
        from apps.api.settings import get_settings
        settings = get_settings()
    return GraphStore(settings.neo4j_uri, settings.neo4j_user, settings.neo4j_password)


def delete_tenant_graph(tenant_id: str, settings: Any = None) -> None:
    get_store(settings).delete_tenant(tenant_id)
