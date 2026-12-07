"""Typed, bounded graph queries over the Neo4j projection. No caller-supplied query language is
ever executed: callers pass a tenant, a start node, hop and row limits and an optional list of
relationship types; the Cypher templates are fixed in packages/graph/store.py."""
import json
from typing import Any

from packages.graph.store import Q_FRONTIER, Q_NODE_EXISTS, Q_NODES, Q_SEARCH, GraphStore, get_store

DEFAULT_HOPS, MAX_HOPS = 3, 5
DEFAULT_LIMIT, MAX_LIMIT = 100, 500
TIMEOUT_S = 2.0


def _node(r: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in r.items() if k != "props_json"}
    out["props"] = json.loads(r["props_json"] or "{}")
    return out


def neighborhood(tenant_id: str, node_key: str, hops: int = DEFAULT_HOPS, limit: int = DEFAULT_LIMIT,
                 rels: list[str] | None = None, store: GraphStore | None = None) -> dict[str, Any] | None:
    store = store or get_store()
    hops = max(1, min(hops, MAX_HOPS))
    limit = max(1, min(limit, MAX_LIMIT))
    if not store.read(tenant_id, Q_NODE_EXISTS, TIMEOUT_S, k=node_key):
        return None
    seen = {node_key}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    frontier = [node_key]
    truncated = False
    for _ in range(hops):
        if not frontier:
            break
        found = store.read(tenant_id, Q_FRONTIER, TIMEOUT_S, f=frontier, rels=rels or None, lim=limit + 1)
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
    nodes = [_node(r) for r in store.read(tenant_id, Q_NODES, TIMEOUT_S, keys=sorted(seen))]
    return {"root": node_key, "hops": hops, "limit": limit, "truncated": truncated,
            "nodes": nodes, "edges": list(edges.values())}


def search_nodes(tenant_id: str, label: str | None, q: str | None, limit: int = 50,
                 store: GraphStore | None = None) -> list[dict[str, Any]]:
    store = store or get_store()
    return [_node(r) for r in store.read(tenant_id, Q_SEARCH, TIMEOUT_S, label=label, q=q or None,
                                         lim=max(1, min(limit, 200)))]
