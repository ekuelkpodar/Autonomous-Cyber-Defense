"""A tenant's dependency network, read from PostgreSQL on the tenant connection.

An edge ``u -> v`` means "u relies on v": a business service relies on the services it depends on and on
the assets that support it. These are relationships the tenant declared in its inventory; none is observed.
The queries are constants and run under row-level security. Neo4j is not read.
"""
import hashlib
from dataclasses import dataclass, field
from typing import Any

import networkx as nx
from sqlalchemy.engine import Connection

from packages.core.db import rows

SNAPSHOT_VERSION = "dependency-snapshot-1.1"            # 1.1: the digest also covers the redundancy flag
SNAPSHOT_VERSIONS = ("dependency-snapshot-1.0", SNAPSHOT_VERSION)
MAX_NODES = 5_000
MAX_EDGES = 20_000

_SERVICES = "SELECT id::text AS id, external_id, name, criticality FROM business_services ORDER BY id LIMIT :n"
_ASSETS = ("SELECT a.id::text AS id, a.external_id, a.name, a.criticality FROM assets a "
           "WHERE a.id IN (SELECT asset_id FROM asset_services) ORDER BY a.id LIMIT :n")
_SUPPORTS = "SELECT service_id::text AS src, asset_id::text AS dst FROM asset_services ORDER BY 1, 2 LIMIT :n"
_DEPENDS = ("SELECT service_id::text AS src, depends_on_id::text AS dst, redundant, dependency_type "
            "FROM service_dependencies ORDER BY 1, 2 LIMIT :n")
_UNLINKED = "SELECT count(*) AS n FROM assets a WHERE a.id NOT IN (SELECT asset_id FROM asset_services)"


class SnapshotTooLarge(Exception):
    def __init__(self, what: str, limit: int):
        super().__init__(f"more than {limit} {what}")
        self.what, self.limit = what, limit


@dataclass
class Snapshot:
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)        # id -> kind, name, external_id, criticality
    edges: list[tuple[str, str, dict[str, Any]]] = field(default_factory=list)   # (relies, on, attributes)
    unlinked_assets: int = 0

    def add_node(self, id: str, kind: str = "service", **attrs: Any) -> None:
        self.nodes[id] = {"kind": kind, "name": id, "external_id": id, "criticality": None, **attrs}

    def add_edge(self, src: str, dst: str, relation: str = "depends_on", **attrs: Any) -> None:
        for n in (src, dst):
            if n not in self.nodes:
                self.add_node(n)
        self.edges.append((src, dst, {"relation": relation, **attrs}))

    def graph(self) -> nx.DiGraph:
        g: nx.DiGraph = nx.DiGraph()
        for n in sorted(self.nodes):
            g.add_node(n, **self.nodes[n])
        for src, dst, attrs in sorted(self.edges, key=lambda e: (e[0], e[1])):
            g.add_edge(src, dst, **attrs)
        return g

    def sha256(self, version: str = SNAPSHOT_VERSION) -> str:
        """Digest of the structure (node ids and kinds, edges, relations and the redundancy flag), independent of read order.

        ``version`` recomputes the digest the way an earlier version did, so a result recorded then can still be
        compared with the network now. Version 1.0 did not cover the redundancy flag.
        """
        if version not in SNAPSHOT_VERSIONS:
            raise ValueError("unknown snapshot version")
        flag = version != "dependency-snapshot-1.0"
        h = hashlib.sha256(version.encode())
        for n in sorted(self.nodes):
            h.update(f"\nN {n} {self.nodes[n]['kind']}".encode())
        for src, dst, attrs in sorted(self.edges, key=lambda e: (e[0], e[1], e[2]["relation"])):
            h.update(f"\nE {src} {dst} {attrs['relation']}{' redundant' if flag and attrs.get('redundant') else ''}".encode())
        return h.hexdigest()

    def describe(self) -> dict[str, Any]:
        kinds: dict[str, int] = {}
        for n in self.nodes.values():
            kinds[n["kind"]] = kinds.get(n["kind"], 0) + 1
        rels: dict[str, int] = {}
        for _, _, a in self.edges:
            rels[a["relation"]] = rels.get(a["relation"], 0) + 1
        return {"snapshot_version": SNAPSHOT_VERSION, "sha256": self.sha256(), "nodes": len(self.nodes), "edges": len(self.edges),
                "nodes_by_kind": kinds, "edges_by_relation": rels, "unlinked_assets": self.unlinked_assets,
                "edge_direction": "an edge from A to B means A relies on B",
                "source": "relationships declared in the tenant's inventory; none is observed"}


def load(conn: Connection, max_nodes: int | None = None, max_edges: int | None = None) -> Snapshot:
    """Read the tenant's network. Above a limit this raises; it never returns part of a network."""
    max_nodes = MAX_NODES if max_nodes is None else max_nodes
    max_edges = MAX_EDGES if max_edges is None else max_edges
    s = Snapshot()
    services = rows(conn, _SERVICES, n=max_nodes + 1)
    assets = rows(conn, _ASSETS, n=max_nodes + 1)
    if len(services) + len(assets) > max_nodes:
        raise SnapshotTooLarge("nodes", max_nodes)
    for kind, found in (("service", services), ("asset", assets)):
        for r in found:
            s.nodes[r["id"]] = {"kind": kind, "name": r["name"], "external_id": r["external_id"], "criticality": r["criticality"]}
    supports = rows(conn, _SUPPORTS, n=max_edges + 1)
    depends = rows(conn, _DEPENDS, n=max_edges + 1)
    if len(supports) + len(depends) > max_edges:
        raise SnapshotTooLarge("edges", max_edges)
    for r in supports:
        s.edges.append((r["src"], r["dst"], {"relation": "supported_by"}))
    for r in depends:
        s.edges.append((r["src"], r["dst"], {"relation": "depends_on", "redundant": r["redundant"], "dependency_type": r["dependency_type"]}))
    s.unlinked_assets = int(rows(conn, _UNLINKED)[0]["n"])
    return s
