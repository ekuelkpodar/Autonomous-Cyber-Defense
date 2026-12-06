"""Typed, bounded graph queries. No caller-supplied query language is ever executed."""
from typing import Any

from sqlalchemy import Connection, text

from packages.core.db import one, rows

DEFAULT_HOPS, MAX_HOPS = 3, 5
DEFAULT_LIMIT, MAX_LIMIT = 100, 500
TIMEOUT_MS = 2000


def neighborhood(conn: Connection, node_key: str, hops: int = DEFAULT_HOPS, limit: int = DEFAULT_LIMIT,
                 rels: list[str] | None = None) -> dict[str, Any] | None:
    hops = max(1, min(hops, MAX_HOPS))
    limit = max(1, min(limit, MAX_LIMIT))
    conn.execute(text(f"SET LOCAL statement_timeout = {TIMEOUT_MS}"))
    start = one(conn, "SELECT node_key FROM graph_nodes WHERE node_key = :k", k=node_key)
    if not start:
        return None
    seen = {node_key}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    frontier = [node_key]
    truncated = False
    for _ in range(hops):
        if not frontier:
            break
        found = rows(conn, """SELECT src_key, rel, dst_key, confidence, asserted, observed_at, valid_from,
                                     valid_to, inference_rule_version, provenance
                              FROM graph_edges
                              WHERE (src_key = ANY(:f) OR dst_key = ANY(:f))
                                AND (CAST(:rels AS text[]) IS NULL OR rel = ANY(CAST(:rels AS text[])))
                              ORDER BY src_key, rel, dst_key LIMIT :lim""",
                     f=frontier, rels=rels or None, lim=limit + 1)
        nxt: list[str] = []
        for e in found:
            key = (e["src_key"], e["rel"], e["dst_key"])
            if key in edges:
                continue
            if len(edges) >= limit:
                truncated = True
                break
            edges[key] = e
            for k in (e["src_key"], e["dst_key"]):
                if k not in seen:
                    seen.add(k)
                    nxt.append(k)
        if truncated:
            break
        frontier = nxt
    nodes = rows(conn, "SELECT node_key, label, ref_id, namespace, props, data_label FROM graph_nodes "
                       "WHERE node_key = ANY(:k) ORDER BY node_key", k=list(seen))
    return {"root": node_key, "hops": hops, "limit": limit, "truncated": truncated,
            "nodes": nodes, "edges": list(edges.values())}


def search_nodes(conn: Connection, label: str | None, q: str | None, limit: int = 50) -> list[dict[str, Any]]:
    return rows(conn, """SELECT node_key, label, namespace, data_label, props FROM graph_nodes
                         WHERE (CAST(:l AS text) IS NULL OR label = :l)
                           AND (CAST(:q AS text) IS NULL OR props->>'name' ILIKE '%' || :q || '%')
                         ORDER BY label, props->>'name' LIMIT :lim""",
                l=label, q=q, lim=max(1, min(limit, 200)))
