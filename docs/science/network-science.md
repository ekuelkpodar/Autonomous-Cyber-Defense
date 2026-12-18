# Network science: what is computed and what it means

Status: first slice (M3.1), tested on small synthetic networks only. Nothing here has been checked
against a real environment or reviewed by a specialist.

## What the network is

`packages/network_science/snapshot.py` reads one tenant's dependency network from PostgreSQL on the
tenant connection (row-level security applies). Neo4j is not read.

- Nodes: business services, and assets that support at least one service. Assets that support no
  service are left out and counted (`unlinked_assets`).
- Edges: "A relies on B". A service relies on each service it depends on and on each asset that
  supports it.
- Every edge is a relationship the tenant declared in its inventory. None is observed, and a
  relationship nobody declared is invisible.
- Not included: identities, software components, findings, controls, network reachability.

A snapshot has a version (`dependency-snapshot-1.1`) and a SHA-256 over its node ids, kinds, edges and
each dependency's redundancy flag, so two results can be compared knowing whether the network was the
same. Version 1.0 left the flag out of the digest although the simulation reads it; `sha256(version)`
still computes the 1.0 digest, so a result recorded then is checked the way it was recorded.

## Measures

Each result carries its own declaration (algorithm, library version, direction, weights, parameters).

| Measure | Algorithm | Reading |
|---|---|---|
| Direct dependents | in-degree | how many nodes rely on this one directly |
| Direct dependencies | out-degree | how many nodes this one relies on directly |
| Transitive dependents | reachability over the condensed graph | how many nodes rely on this one directly or through others; members of one cycle count each other |
| Dependents with no declared fallback | the same reachability, leaving out relationships declared redundant | how many nodes rely on this one through a chain in which no dependency is declared redundant; the gap to transitive dependents is the nodes whose every chain passes a declared fallback |
| Betweenness centrality | Brandes, shortest paths, normalised, endpoints excluded, directed | share of shortest reliance paths between other nodes that pass through this one |
| Betweenness with no declared fallback | the same, leaving out relationships declared redundant | the same share when only dependencies with no declared fallback are followed |
| PageRank | power iteration, alpha 0.85, tolerance 1e-12, plain Python in sorted order | weight of a node when importance flows along reliance |

Whole-network facts: number and sizes of separate groups, dependency cycles (strongly connected
components and self-references), cut points and bridges (direction ignored), density, and the longest
chain, which is reported as not defined while a cycle exists. A `without_fallback` section repeats the
number of groups, the cut points and the number of bridges with relationships declared redundant left
out; each of its cut points says whether it is also one of the whole network. A cut point that appears
only there is a node whose other connections are all declared fallbacks.

All measures are exact and unweighted. Each declaration lists the relationship attributes the measure
reads (`edge_attributes_used`): "dependents with no declared fallback", "betweenness with no declared
fallback" and the `without_fallback` structure section read the `redundant` flag, and take it as
declared; whether a fallback works is not known here. They follow the same rule
as the outage simulation (a redundant dependency does not take its dependent down). The dependency type,
confidence and criticality are not used. Ties are ordered by name, then id, so a result is reproducible.

## Limits

| Limit | Value | Behaviour above it |
|---|---|---|
| Nodes in a request | 5,000 | 413 `network_too_large`; nothing is computed |
| Edges in a request | 20,000 | same |
| Betweenness | 2,000 nodes | that measure is reported as not computed; never sampled |
| Rows per ranking | 100 | the request is rejected above it |

Timing, one run on the development container while other work was running: a sparse synthetic network
of 5,000 nodes and 9,480 edges took 4.5 s for betweenness and under 0.2 s for everything else; 2,000
nodes took 0.3 s for betweenness. Dense networks were not timed.

## What this is not

- Not a risk score. No measure feeds the priority formula, an alert or a plan.
- Not a prediction of failure or attack. No cascade, percolation or attack-path simulation exists yet.
- Not stored. Each request recomputes from current rows; there is no history of results.

## API

- `GET /api/v1/network/measures`: declarations and limits (`reference.read`).
- `GET /api/v1/network/analysis?top=20&measure=...`: structure and rankings for the caller's tenant
  (`tenant.read`). Read-only; no query, graph or parameter beyond these is accepted.

## Not built

Weighted and temporal measures, multilayer networks (identity, network reachability), community
detection, a redundancy-aware PageRank, k-core, percolation and cascade models, comparison between
snapshots, and any use of observed traffic.
