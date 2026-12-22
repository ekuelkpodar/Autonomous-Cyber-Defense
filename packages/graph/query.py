"""Typed, bounded graph queries over the Neo4j projection. No caller-supplied query language is
ever executed: callers pass a tenant, a start node, hop and row limits and an optional list of
relationship types; the Cypher templates are fixed in packages/graph/store.py."""
import json
from typing import Any

from packages.graph.store import (
    MAX_PATH_HOPS,
    Q_ASSET_IDENTITIES,
    Q_ASSET_OPEN_ALERTS,
    Q_ASSET_OPEN_FINDINGS,
    Q_DEPENDENCIES,
    Q_DEPENDENTS,
    Q_FRONTIER,
    Q_NODE_EXISTS,
    Q_NODES,
    Q_PATHS,
    Q_SEARCH,
    Q_SEARCH_LABEL,
    Q_SUPPORTED,
    Q_SUPPORTING_ASSETS,
    GraphStore,
    get_store,
)

DEFAULT_HOPS, MAX_HOPS = 3, 5
DEFAULT_LIMIT, MAX_LIMIT = 100, 500
TIMEOUT_S = 2.0
DEFAULT_PATH_HOPS = 5
MAX_PATHS = 20
PATH_ROOT_LABELS = ("Asset", "BusinessService")
PATH_BASIS = ("Declared SUPPORTS and DEPENDS_ON relationships only. Reachability, not a prediction: a dependency "
              "nobody declared is not in the graph. A service marked as reached only through a redundant dependency "
              f"is one whose every declared route of up to {MAX_PATH_HOPS} steps passes a dependency someone declared redundant; whether that "
              "redundancy works is not known here.")
RELIES_BASIS = ("What the imported inventory declares: which assets support this service or the services it depends on, "
                "the open findings and alerts recorded on those assets, and the identities declared as authorized for "
                "them. Declared authorization is not observed access, and nothing here is a statement about exploitability.")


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
    return [_node(r) for r in store.read(tenant_id, Q_SEARCH_LABEL if label else Q_SEARCH, TIMEOUT_S, label=label or None, q=q or None,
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
        first = store.read(tenant_id, Q_SUPPORTED, TIMEOUT_S, k=node_key, lim=MAX_LIMIT + 1)
        many_supported, first = len(first) > MAX_LIMIT, first[:MAX_LIMIT]
        for s in first:
            step = {"rel": "SUPPORTS", "confidence": s["confidence"], "asserted": s["asserted"],
                    "src_key": node_key, "dst_key": s["node_key"]}
            found[s["node_key"]] = {"node_key": s["node_key"], "distance": 1, "path": [node_key, s["node_key"]], "steps": [step]}
        roots, lead = [s["node_key"] for s in first], 1
    else:
        roots, lead = [node_key], 0
    truncated, hard, hard_complete = lead == 1 and many_supported, set(), True
    if roots and hops > lead:
        got = store.read(tenant_id, Q_DEPENDENTS, TIMEOUT_S, roots=roots, h=hops - lead, lim=MAX_LIMIT + 1, hard=False)
        truncated = len(got) > MAX_LIMIT
        # A second search that may not cross a dependency declared redundant: what it still reaches
        # depends on the node without any declared fallback.
        # It looks as far as a path may go, not only as far as was asked: a service one step away over a fallback
        # may also be reached over a longer route without one, and then it is not "only through a fallback".
        hard_rows = store.read(tenant_id, Q_DEPENDENTS, TIMEOUT_S, roots=roots, h=MAX_PATH_HOPS, lim=MAX_LIMIT + 1, hard=True)
        hard, hard_complete = {r["node_key"] for r in hard_rows}, len(hard_rows) <= MAX_LIMIT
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
        # None: the search without fallbacks was cut off, so "no route without one" was not established.
        i["only_through_redundant_dependency"] = (False if i["distance"] <= lead or i["node_key"] in hard
                                                  else True if hard_complete else None)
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


def relies_on(tenant_id: str, node_key: str, hops: int = DEFAULT_PATH_HOPS, limit: int = DEFAULT_LIMIT,
              store: GraphStore | None = None) -> dict[str, Any] | None:
    """What a service (or one asset) rests on: the services it declares it depends on, the assets
    supporting any of them, and what is open or authorized on those assets. None if the node does
    not exist; ValueError if it is not an asset or a service."""
    if node_label(node_key) not in PATH_ROOT_LABELS:
        raise ValueError("starts from an Asset or a BusinessService")
    store = store or get_store()
    hops = max(1, min(hops, MAX_PATH_HOPS))
    limit = max(1, min(limit, MAX_LIMIT))
    if not store.read(tenant_id, Q_NODE_EXISTS, TIMEOUT_S, k=node_key):
        return None
    truncated = False
    services: list[dict[str, Any]] = []
    via: dict[str, list[str]] = {}
    if node_label(node_key) == "Asset":
        asset_keys = [node_key]
    else:
        got = store.read(tenant_id, Q_DEPENDENCIES, TIMEOUT_S, k=node_key, h=hops, lim=MAX_LIMIT + 1)
        truncated = len(got) > MAX_LIMIT
        services = [{"node_key": node_key, "distance": 0, "path": [node_key], "steps": []}] + [
            {"node_key": r["node_key"], "distance": r["distance"], "path": r["path"], "steps": r["steps"]}
            for r in got[:MAX_LIMIT]]
        links = store.read(tenant_id, Q_SUPPORTING_ASSETS, TIMEOUT_S, keys=[s["node_key"] for s in services],
                           lim=MAX_LIMIT + 1)
        truncated = truncated or len(links) > MAX_LIMIT
        for r in links[:MAX_LIMIT]:
            via.setdefault(r["asset_key"], []).append(r["service_key"])
        asset_keys = sorted(via)
    truncated = truncated or len(asset_keys) > limit
    asset_keys = asset_keys[:limit]
    assets = {k: {"node_key": k, "via_services": via.get(k, []), "open_findings": [], "open_alerts": [],
                  "authorized_identities": []} for k in asset_keys}
    for field, query in (("open_findings", Q_ASSET_OPEN_FINDINGS), ("open_alerts", Q_ASSET_OPEN_ALERTS),
                         ("authorized_identities", Q_ASSET_IDENTITIES)):
        found = store.read(tenant_id, query, TIMEOUT_S, keys=asset_keys, lim=MAX_LIMIT + 1) if asset_keys else []
        truncated = truncated or len(found) > MAX_LIMIT
        for r in found[:MAX_LIMIT]:
            item = {k: v for k, v in r.items() if k not in ("asset_key", "vulnerability_props")}
            if "vulnerability_props" in r:
                item["kev_listed"] = json.loads(r["vulnerability_props"] or "{}").get("kev_listed")
            assets[r["asset_key"]][field].append(item)
    keys = sorted({node_key} | set(asset_keys) | {k for s in services for k in s["path"]})
    nodes = {n["node_key"]: n for n in (_node(r) for r in store.read(tenant_id, Q_NODES, TIMEOUT_S, keys=keys))}
    for item in [*assets.values(), *services]:
        item["name"] = nodes.get(item["node_key"], {}).get("props", {}).get("name")
    # Assets with something open first, then by name.
    ordered = sorted(assets.values(), key=lambda a: (-(len(a["open_findings"]) + len(a["open_alerts"])), a["name"] or ""))
    return {"root": node_key, "hops": hops, "limit": limit, "truncated": truncated, "basis": RELIES_BASIS,
            "services": services, "assets": ordered, "nodes": list(nodes.values())}
