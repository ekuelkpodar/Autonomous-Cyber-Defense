# Implementation roadmap

This extends the repository's P0, P1 and P2 phases; it does not replace them. P0 and P1 are done
(fixture-only). The milestones below are the directive's M0 to M9. Status words: **done** (tested
here on synthetic data), **started**, **not started**, **blocked** (needs a decision or access).

## Dependency order

```mermaid
flowchart TD
  M0[M0 discovery and baseline] --> M1[M1 semantic foundation]
  M1 --> M3[M3 network science]
  M1 --> M5[M5 regulatory and compliance]
  M0 --> M2[M2 expanded intelligence]
  M3 --> M4[M4 complex systems and simulation]
  M2 --> M6[M6 agentic intelligence]
  M1 --> M6
  M4 --> M7[M7 governed decisions]
  M6 --> M7
  M5 --> M7
  M7 --> M9[M9 sectors and ecosystem]
  M8[M8 hardening, in parallel with all] -.-> M7
```

M3 can start now: it reads the dependency rows that already exist and needs nothing from M2.

## Milestones

| Milestone | Status | Done so far | Next work item | Acceptance |
|---|---|---|---|---|
| M0 | **done** | audit, gap analysis, invariants, traceability, baseline results | keep `progress.md` current | documents exist and cite real results |
| M1 | **started** | M1.1: six modules, shapes, mapping, RDF and JSON-LD export, validation, API, explorer, tests | M1.2 alignment review; M1.3 map incidents, alerts, events, identities, obligations; M1.4 durable validation job | existing assets, vulnerabilities, services, controls and evidence map to a validated representation without changing existing APIs: **met for M1.1** on synthetic tenants |
| M2 | not started | (earlier work: feed subsets, offline importers) | three offline parsers for telemetry formats; source dashboard | approved intelligence ingested with provenance and correlated with synthetic assets |
| M3 | **started** | M3.1: tenant-scoped dependency snapshot from PostgreSQL rows; degree, transitive dependents, betweenness, PageRank, components, cycles, cut points, bridges, longest chain, each with a declaration and known-answer tests; API and console page. M3.2 so far: dependents, betweenness and cut points with no declared fallback (read the redundancy flag); snapshot digest 1.1 covers the flag | M3.2 remainder: weighted measures, snapshot comparison; M3.3 identity and reachability layers | reproducible, mathematically checked results on known and synthetic graphs |
| M4 | **started** | one deterministic what-if; M4.1: a seeded random-outage model over the dependency snapshot, recorded with seed, limits, assumptions and snapshot digest | M4.2 done (protection assumption, paired comparison of two runs); single assets and pairs ranked by paired reruns, greedy sequence, protection that works in part, plans can cite runs (2026-12-09); per-asset effectiveness and requester-stated cost (2026-12-09); open: a cost budget, correlated and per-asset failure, recovery time, partly effective mitigations | strategies compared with stated uncertainty; nothing external changes |
| M5 | not started | tenant-entered obligations, review, derived status | obligation module in the ontology; import of one public machine-readable catalogue (blocked, D-1); change comparison | obligation traced through reviewed mappings to scoped assets and accepted evidence |
| M6 | not started | gateway and mock provider | retrieval over PostgreSQL full text plus graph templates; citation check; abstention; evaluation set | structured, evidence-linked answers that abstain and cannot bypass policy |
| M7 | not started | plan workflow, policy, signed export | recommendation records linked to simulation runs; decision comparison | recommendation-to-verification workflow on synthetic data with no execution path |
| M8 | started (earlier work) | fail-closed settings, audit anchors, retention, supply-chain gates | OIDC (blocked, D-2); isolation decision (D-3); image findings triage (D-4) | readiness gates pass; not "production-approved" without an independent review |
| M9 | not started | | sector contract and three synthetic extensions; integration contracts (related repositories not inspected yet) | sector demos on synthetic data; contracts tested against real interfaces or marked mock |

## Decisions needed from the owner

| ID | Decision | Blocks |
|---|---|---|
| D-1 | May real public datasets be fetched (NIST CSF and SP 800-53 in OSCAL, full ATT&CK and D3FEND, NVD window, OSV archives)? Which ones? | M2, M5 |
| D-2 | Which identity provider for OIDC? | M8 |
| D-3 | Isolation target: per-tenant database roles, databases, Neo4j edition | M8 |
| D-4 | Which newer image tags to adopt after the first scan (critical findings in two service images) | M8 |
| D-5 | A resolvable base IRI for the ontology namespace, and the licence the ontology files are published under | M1.2, M9 |
| D-6 | Access to the other Applied Insight repositories (only this repository is in scope for this session) | M5, M9 |
| D-7 | Whether a real model provider may be configured, and which | M6 |
| D-8 | Whether to open a pull request for this branch | none |
| D-9 | **Decided 2026-12-21: keep the generated graph between steps. Built (progress 50, migration 0030).** Background validation runs for minutes in one worker transaction. Splitting it into bounded steps needs one of: keeping the generated graph between steps (today it is never stored), or accepting a verdict assembled from records read at different moments. Which, or neither? | M1.4 follow-up |
| D-10 | **Decided 2026-12-21: a new core destination rule, in replay only, results to the owner before it raises any alert. Built as a candidate (progress 51). Decided 2026-12-22: made a shipped rule that raises alerts, with ranges and list set per tenant and stored (progress 66).** Which pattern the first rule that interprets network or file events should detect (today the only rule over them relays the sensor's own high or critical alert) | M2 detection |
| D-11 | **Approved 2026-12-21 and built (progress 48): batches, one chained audit entry per alert.** Finding detection writes one alert and one audit entry at a time (25 to 31 s for 6,062 alerts after a 120,000-asset import). May a run write its alerts in batches while still chaining one audit entry per alert, or must each alert and its entry stay one statement pair? Nothing is changed until this is decided | Performance |
| D-12 | **Approved 2026-12-21 and built (progress 49, ADR 0002 amended).** The first graph projection after a large import is bounded by Neo4j's cost per written row. Four parallel write sessions measured 45.5 s against 66.9 s for 543,000 rows, with the graph consistent afterwards but with lock waits between sessions that the driver retried. Accepting this means amending ADR 0002 again (writes within the additions phase would no longer be in one order). Accept, or keep one session? | Performance |
| D-13 | **Approved 2026-12-21: machine credential with its own role, batches signed with Ed25519 (adds the `cryptography` package). Built for collectors: registered public keys, role `machine_collector`, `POST /ai/events/signed-batches`. An agent runtime asking for a decision still uses a platform user.** An agent runtime or collector calls the AI routes as an ordinary platform user. Should there be a machine credential with its own role, and should event batches be signed? | AI governance |

## Backlog in order (each with its acceptance test)

1. ~~M3.1 network-science core~~ **done 2026-12-08** (`tests/test_network_science.py`: known answers for
   path, star, ring, components and cycles; tenant isolation; declarations; limits refuse).
2. ~~M1.3 map the remaining graph entities~~ **done 2026-12-08** for obligations, identities, alerts,
   incidents and techniques (mapping 1.2). Events stay unmapped on purpose (volume); countermeasures and plans are open. Accept: round-trip and shape tests per kind; "resembles" stays a claim.
3. ~~M1.4 validation as a durable job~~ **done 2026-12-08** (`tests/test_semantic_jobs.py`: the job is a
   row before any worker runs, the verdict is stored with the content hash, a lost message is recovered
   by asking again, and a queued, failed or oversized job has no verdict). Not timed on a large tenant.
4. ~~M4.1 recorded simulation runs~~ **done 2026-12-08** (`tests/test_simulation.py`: same seed and
   snapshot give the same result; the estimate brackets a hand-computed answer; limits refuse; the run
   stores model version, assumptions and snapshot digest).
5. **M2.1 three offline telemetry parsers** against synthetic files in each tool's documented format. *Done 2026-12-08 (fixture-only).*
6. **M6.1 retrieval with checked citations and abstention**, mock provider only. *Done 2026-12-08 (fixture-only).*
7. **M1.2 alignment review** of UCO, STIX, D3FEND and OSCAL terms (needs D-1 or operator files).
8. Research backlog (experimental, not scheduled): temporal and multilayer networks, hypergraphs,
   embeddings, link prediction, graph neural networks, percolation, controllability.
