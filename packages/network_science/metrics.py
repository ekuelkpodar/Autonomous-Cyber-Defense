"""Structural measures of a dependency snapshot.

Every measure is returned with a declaration: the algorithm, whether direction and weights are used, its
parameters, what the number means and what it does not. A measure describes the shape of the declared
network. It is not a risk score, not a likelihood and not an observation, and no measure here changes one.
Above its size limit a measure is reported as not computed; it is never sampled or approximated silently.
"""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import networkx as nx

from packages.network_science.snapshot import Snapshot

ANALYSIS_VERSION = "network-analysis-1.2"
LIBRARY = f"networkx {nx.__version__}"
MAX_TOP = 100
CAUTION = ("Computed from relationships the tenant declared in its inventory. A missing relationship is invisible here. "
           "The redundancy flag is used only by the measures and the structure section that declare it, and is taken as "
           "declared: whether a fallback works "
           "is not known here. Dependency type, confidence and criticality are not used. A high value is a reason to look, not a finding.")


@dataclass(frozen=True)
class Measure:
    id: str
    title: str
    algorithm: str
    directed: bool
    meaning: str
    fn: Callable[[nx.DiGraph], dict[str, float]]
    parameters: tuple[tuple[str, Any], ...] = ()
    max_nodes: int | None = None            # None: allowed up to the snapshot limit
    edge_attributes: tuple[str, ...] = ()   # declared attributes of a relationship the measure reads
    exact: bool = True                      # False: computed by iteration to the stated tolerance, not in closed form

    def declaration(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "algorithm": self.algorithm, "library": LIBRARY, "directed": self.directed,
                "weighted": False, "exact": self.exact, "parameters": dict(self.parameters), "meaning": self.meaning,
                "max_nodes": self.max_nodes, "edge_attributes_used": list(self.edge_attributes)}


def pagerank(g: nx.DiGraph, alpha: float = 0.85, tol: float = 1e-12, max_iter: int = 500) -> dict[str, float]:
    """Power iteration in plain Python, in sorted node order so the result is reproducible.

    Rank flows along "relies on", so a node relied on by many well-ranked nodes ranks high. A node that
    relies on nothing spreads its rank evenly.
    """
    nodes = sorted(g)
    n = len(nodes)
    if n == 0:
        return {}
    rank = dict.fromkeys(nodes, 1.0 / n)
    out = {v: g.out_degree(v) for v in nodes}
    for _ in range(max_iter):
        dangling = sum(rank[v] for v in nodes if out[v] == 0)
        nxt = dict.fromkeys(nodes, (1.0 - alpha) / n + alpha * dangling / n)
        for v in nodes:
            if out[v]:
                share = alpha * rank[v] / out[v]
                for w in g.successors(v):
                    nxt[w] += share
        delta = sum(abs(nxt[v] - rank[v]) for v in nodes)
        rank = nxt
        if delta < tol:
            return rank
    raise ArithmeticError("pagerank did not converge")


def transitive_dependents(g: nx.DiGraph) -> dict[str, float]:
    """For each node, how many other nodes rely on it directly or through others."""
    cond = nx.condensation(g)                         # one node per strongly connected component
    reach: dict[int, set[int]] = {}
    for c in nx.topological_sort(cond):               # components that rely come before what they rely on
        mine = set()
        for p in cond.predecessors(c):
            mine |= reach[p] | {p}
        reach[c] = mine
    size = {c: len(cond.nodes[c]["members"]) for c in cond}
    result = {}
    for c in cond:
        upstream = sum(size[p] for p in reach[c])
        for v in cond.nodes[c]["members"]:
            result[v] = float(upstream + size[c] - 1)
    return result


def without_fallback(g: nx.DiGraph) -> nx.DiGraph:
    """The same nodes with only the relationships not declared redundant."""
    hard: nx.DiGraph = nx.DiGraph()
    hard.add_nodes_from(sorted(g))
    hard.add_edges_from((u, v) for u, v, a in sorted(g.edges(data=True), key=lambda e: (e[0], e[1])) if not a.get("redundant"))
    return hard


def dependents_without_fallback(g: nx.DiGraph) -> dict[str, float]:
    """Transitive dependents counted only along chains in which no relationship is declared redundant."""
    return transitive_dependents(without_fallback(g))


MEASURES: tuple[Measure, ...] = (
    Measure("direct_dependents", "Direct dependents", "in-degree", True,
            "How many nodes rely on this one directly.", lambda g: {v: float(d) for v, d in g.in_degree()}),
    Measure("direct_dependencies", "Direct dependencies", "out-degree", True,
            "How many nodes this one relies on directly.", lambda g: {v: float(d) for v, d in g.out_degree()}),
    Measure("transitive_dependents", "Transitive dependents", "reachability over the condensed graph", True,
            "How many nodes rely on this one directly or through others. Members of one dependency cycle count each other.",
            transitive_dependents),
    Measure("dependents_without_fallback", "Dependents with no declared fallback",
            "reachability over the condensed graph, leaving out relationships declared redundant", True,
            "How many nodes rely on this one through a chain in which no dependency is declared redundant. The gap to "
            "transitive dependents is the nodes whose every chain to this one passes a declared fallback. Whether a "
            "declared fallback works is not known here.",
            dependents_without_fallback, edge_attributes=("redundant",)),
    Measure("betweenness", "Betweenness centrality", "Brandes, shortest paths, normalised, endpoints excluded", True,
            "Share of shortest reliance paths between other nodes that pass through this one: a node many chains run through.",
            lambda g: nx.betweenness_centrality(g, normalized=True, endpoints=False), max_nodes=2_000),
    Measure("betweenness_without_fallback", "Betweenness with no declared fallback",
            "Brandes, shortest paths, normalised, endpoints excluded, leaving out relationships declared redundant", True,
            "Share of shortest reliance paths between other nodes that pass through this one when only dependencies with no "
            "declared fallback are followed. Whether a declared fallback works is not known here.",
            lambda g: nx.betweenness_centrality(without_fallback(g), normalized=True, endpoints=False), max_nodes=2_000,
            edge_attributes=("redundant",)),
    Measure("pagerank", "PageRank", "power iteration", True,
            "Relative weight of a node when importance flows along reliance: relied on by many nodes that are themselves relied on.",
            pagerank, parameters=(("alpha", 0.85), ("tolerance", 1e-12), ("max_iterations", 500)), exact=False),
)
BY_ID = {m.id: m for m in MEASURES}


def _label(s: Snapshot, node: str) -> dict[str, Any]:
    n = s.nodes[node]
    return {"id": node, "kind": n["kind"], "name": n["name"], "external_id": n["external_id"], "criticality": n["criticality"]}


def _ranked(s: Snapshot, values: dict[str, float], top: int) -> list[dict[str, Any]]:
    order = sorted(values, key=lambda v: (-values[v], str(s.nodes[v]["name"]), v))
    return [{**_label(s, v), "value": round(values[v], 6)} for v in order[:top] if values[v] > 0]


def structure(s: Snapshot, g: nx.DiGraph) -> dict[str, Any]:
    """Whole-network facts: components, dependency cycles, cut points and the longest chain."""
    u = g.to_undirected(as_view=True)
    components = sorted((sorted(c) for c in nx.connected_components(u)), key=lambda c: (-len(c), c))
    cycles = sorted((sorted(c) for c in nx.strongly_connected_components(g) if len(c) > 1), key=lambda c: (-len(c), c))
    loops = sorted(v for v in g if g.has_edge(v, v))
    acyclic = not cycles and not loops
    chain = nx.dag_longest_path(g) if acyclic and len(g) else []
    cut = sorted(nx.articulation_points(u), key=lambda v: (str(s.nodes[v]["name"]), v))
    # Two nodes that depend on each other are joined by two relationships; removing one of them splits nothing.
    bridges = sorted(tuple(sorted(e)) for e in nx.bridges(u) if not (g.has_edge(e[0], e[1]) and g.has_edge(e[1], e[0])))
    n = len(g)
    hard = without_fallback(g)
    hu = hard.to_undirected(as_view=True)
    hard_cut = sorted(nx.articulation_points(hu), key=lambda v: (str(s.nodes[v]["name"]), v))
    in_full = set(cut)
    return {
        "nodes": n, "edges": g.number_of_edges(),
        "density": round(nx.density(g), 6) if n > 1 else 0.0,
        "components": {"count": len(components), "sizes": [len(c) for c in components[:50]],
                       "meaning": "Groups with no declared relationship between them (direction ignored)."},
        "dependency_cycles": {"count": len(cycles) + len(loops),
                              "items": [[_label(s, v) for v in c] for c in cycles[:20]] + [[_label(s, v)] for v in loops[:20]],
                              "meaning": "Nodes that rely on each other in a loop: an inventory mistake or a real circular dependency."},
        "cut_points": {"count": len(cut), "items": [_label(s, v) for v in cut[:MAX_TOP]],
                       "algorithm": "articulation points, direction ignored",
                       "meaning": "Removing this node splits the declared network into separate parts."},
        "bridges": {"count": len(bridges), "items": [[_label(s, a), _label(s, b)] for a, b in bridges[:MAX_TOP]],
                    "algorithm": "bridges, direction ignored",
                    "meaning": "Removing this one relationship splits the declared network."},
        "without_fallback": {
            "edge_attributes_used": ["redundant"], "relationships_left_out": g.number_of_edges() - hard.number_of_edges(),
            "components": nx.number_connected_components(hu),
            "cut_points": {"count": len(hard_cut),
                           "items": [{**_label(s, v), "also_with_fallbacks": v in in_full} for v in hard_cut[:MAX_TOP]]},
            "bridges": sum(1 for a, b in nx.bridges(hu) if not (hard.has_edge(a, b) and hard.has_edge(b, a))),
            "algorithm": "components, articulation points and bridges, direction ignored, leaving out relationships declared redundant",
            "meaning": "The same facts when a dependency declared redundant is not counted as a connection. A cut point listed "
                       "here and not above is one whose other connections are all declared fallbacks. Redundancy is taken as "
                       "declared; whether a fallback works is not known here."},
        "longest_chain": {"computed": acyclic, "length": max(len(chain) - 1, 0) if acyclic else None,
                          "items": [_label(s, v) for v in chain] if acyclic else [],
                          "reason": None if acyclic else "has_cycles",
                          "meaning": "The longest run of nodes each relying on the next. Not defined while a dependency cycle exists."},
    }


def analyse(s: Snapshot, top: int = 20, only: list[str] | None = None) -> dict[str, Any]:
    """All measures for one snapshot. `only` names measures to compute; unknown names raise KeyError."""
    top = max(1, min(int(top), MAX_TOP))
    chosen = [BY_ID[i] for i in only] if only else list(MEASURES)
    g = s.graph()
    measures = []
    for m in chosen:
        d = m.declaration()
        if m.max_nodes is not None and len(g) > m.max_nodes:
            measures.append({**d, "computed": False, "reason": "too_large", "top": [], "nonzero": None, "max": None})
            continue
        values = m.fn(g)
        measures.append({**d, "computed": True, "reason": None, "top": _ranked(s, values, top),
                         "nonzero": sum(1 for v in values.values() if v > 0),
                         "max": round(max(values.values()), 6) if values else None})
    return {"analysis_version": ANALYSIS_VERSION, "snapshot": s.describe(), "structure": structure(s, g), "measures": measures,
            "caution": CAUTION}


def values(s: Snapshot, measure: str) -> dict[str, float]:
    """Every node's value for one measure, for tests and scripts."""
    return BY_ID[measure].fn(s.graph())
