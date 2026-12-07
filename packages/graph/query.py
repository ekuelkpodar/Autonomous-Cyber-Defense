"""Typed, bounded graph queries over the Neo4j projection. No caller-supplied query language is
ever executed: callers pass a tenant, a start node, hop and row limits and an optional list of
relationship types; the Cypher templates are fixed in packages/graph/store.py."""
import json
from typing import Any

from packages.graph.store import (
    MAX_PATH_HOPS,
    Q_DEPENDENTS,
    Q_FRONTIER,
    Q_NODE_EXISTS,
    Q_NODES,
    Q_PATHS,
    Q_SEARCH,
    Q_SUPPORTED,
    GraphStore,
    get_store,
)

DEFAULT_HOPS, MAX_HOPS = 3, 5
DEFAULT_LIMIT, MAX_LIMIT = 100, 500
TIMEOUT_S = 2.0
DEFAULT_PATH_HOPS = 5
MAX_PATHS = 20
PATH_ROOT_LABELS = ("Asset", "BusinessService")
PATH_BASIS = ("Declared SUPPORTS and DEPENDS_ON relationships only. Reachability, not a prediction: redundancy and "
              "dependency type are not considered here (the scenario simulation does that), and a dependency "
              "nobody declared is not in the graph.")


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


def node_label(node_key: str) -> str:
    return node_key.split(":", 1)[0]


def _weakest(steps: list[dict[str, Any]]) -> float | None:
    vals = [s["confidence"] for s in steps if s["confidence"] is not None]
    return min(vals) if vals else None


def impact(tenant_id: str, node_key: str, hops: int = DEFAULT_PATH_HOPS, limit: int = DEFAULT_LIMIT,
           store: GraphStore | None = None) -> dict[str, Any] | None:
    """Business services that declare, directly or through other services, a dependency on this asset
    or service. One shortest declared path is returned for each. None if the node does not exist;
    ValueError if it is not an asset or a service."""
    if node_label(node_key) not in PATH_ROOT_LABELS:
        raise ValueError("impact starts from an Asset or a BusinessService")
    store = store or get_store()
    hops = max(1, min(hops, MAX_PATH_HOPS))
    limit = max(1, min(limit, MAX_LIMIT))
    if not store.read(tenant_id, Q_NODE_EXISTS, TIMEOUT_S, k=node_key):
        return None
    found: dict[str, dict[str, Any]] = {}
    if node_label(node_key) == "Asset":
        first = store.read(tenant_id, Q_SUPPORTED, TIMEOUT_S, k=node_key, lim=MAX_LIMIT)
        for s in first:
            step = {"rel": "SUPPORTS", "confidence": s["confidence"], "asserted": s["asserted"],
                    "src_key": node_key, "dst_key": s["node_key"]}
            found[s["node_key"]] = {"node_key": s["node_key"], "distance": 1, "path": [node_key, s["node_key"]], "steps": [step]}
        roots, lead = [s["node_key"] for s in first], 1
    else:
        roots, lead = [node_key], 0
    truncated = False
    if roots and hops > lead:
        got = store.read(tenant_id, Q_DEPENDENTS, TIMEOUT_S, roots=roots, h=hops - lead, lim=MAX_LIMIT + 1)
        truncated = len(got) > MAX_LIMIT
        for r in got[:MAX_LIMIT]:
            # Paths come back as dependent -> ... -> root; show them from the failing node outwards.
            prefix = found[r["path"][-1]] if lead else None
            item = {"node_key": r["node_key"], "distance": r["distance"] + lead,
                    "path": (prefix["path"][:1] if prefix else []) + r["path"][::-1],
                    "steps": (prefix["steps"] if prefix else []) + r["steps"][::-1]}
            best = found.get(r["node_key"])
            if best is None or item["distance"] < best["distance"]:
                found[r["node_key"]] = item
    items = sorted(found.values(), key=lambda i: (i["distance"], i["node_key"]))
    truncated = truncated or len(items) > limit
    items = items[:limit]
    for i in items:
        i["weakest_confidence"] = _weakest(i["steps"])
    keys = sorted({node_key} | {k for i in items for k in i["path"]})
    nodes = {n["node_key"]: n for n in (_node(r) for r in store.read(tenant_id, Q_NODES, TIMEOUT_S, keys=keys))}
    for i in items:
        i["name"] = nodes.get(i["node_key"], {}).get("props", {}).get("name")
    return {"root": node_key, "hops": hops, "limit": limit, "truncated": truncated, "basis": PATH_BASIS,
            "services": items, "nodes": list(nodes.values())}


def dependency_paths(tenant_id: str, src_key: str, dst_key: str, hops: int = DEFAULT_PATH_HOPS,
                     store: GraphStore | None = None) -> dict[str, Any] | None:
    """Shortest declared paths from src to dst, following SUPPORTS and DEPENDS_ON in their direction
    (src relies on, or supports something that relies on, dst). An empty list means no declared path
    within the hop limit, which is not evidence that the two are independent."""
    for k in (src_key, dst_key):
        if node_label(k) not in PATH_ROOT_LABELS:
            raise ValueError("paths run between Assets and BusinessServices")
    store = store or get_store()
    hops = max(1, min(hops, MAX_PATH_HOPS))
    for k in (src_key, dst_key):
        if not store.read(tenant_id, Q_NODE_EXISTS, TIMEOUT_S, k=k):
            return None
    got = [] if src_key == dst_key else store.read(tenant_id, Q_PATHS, TIMEOUT_S, src=src_key, dst=dst_key, h=hops, lim=MAX_PATHS + 1)
    paths = [{"path": r["path"], "steps": r["steps"], "length": len(r["steps"]), "weakest_confidence": _weakest(r["steps"])}
             for r in got[:MAX_PATHS]]
    keys = sorted({src_key, dst_key} | {k for p in paths for k in p["path"]})
    return {"from": src_key, "to": dst_key, "hops": hops, "truncated": len(got) > MAX_PATHS, "basis": PATH_BASIS,
            "paths": paths, "nodes": [_node(r) for r in store.read(tenant_id, Q_NODES, TIMEOUT_S, keys=keys)]}
