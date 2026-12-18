# Requirements traceability

One row per requirement group of the directive (section number in the first column). Status:
**met** (tested here on synthetic data), **partial**, **open**, **blocked**. "Met" never means
validated on real data. Requirements are split further when work on them starts; the M1 rows are
already at that level.

## M0 and M1 (worked on in this pass)

| ID | § | Requirement | Where | Depends on | Acceptance | Tests | Status |
|---|---|---|---|---|---|---|---|
| R-M0-1 | 3 | Repository audit with actual baseline | `docs/evolution/repository-audit.md` | none | cites real results | n/a | met |
| R-M0-2 | 3 | Gap analysis, roadmap, invariants, progress | `docs/evolution/` | R-M0-1 | documents exist | n/a | met |
| R-M1-1 | 6 | Versioned Turtle modules: core, asset, vulnerability, business service, evidence, security control | `ontologies/*/` | none | each has version, labels, descriptions, domain and range | `test_every_module_is_versioned_described_and_refers_only_to_defined_terms` | met (draft) |
| R-M1-2 | 6 | SHACL validation rules | `ontologies/shapes/` | R-M1-1 | example conforms; every invalid case is rejected by the named shape | `test_shapes_accept_the_example_reject_every_invalid_case_and_the_competency_questions_are_answered` | met |
| R-M1-3 | 6 | Competency questions and example instances | `ontologies/competency_questions.yaml`, `ontologies/examples/` | R-M1-1 | 10 questions answered on the example | same test | met |
| R-M1-4 | 7 | Deterministic mapping from PostgreSQL records to RDF, with round trip | `packages/semantic/mapping.py` | R-M1-1 | every mapped column survives the round trip | `test_every_mapped_record_round_trips_through_rdf` | met for 7 record kinds |
| R-M1-5 | 7 | Relationship kinds kept apart (observed, imported, declared, inferred, hypothesis, simulated, verified, disputed); no silent promotion | `core.ttl`, `mapping.py`, `core.shapes.ttl` | R-M1-4 | kind fixed per relationship; promotion rejected by a shape | `test_mapping_keeps_claim_kinds_apart_and_gives_stable_identifiers` | met; only imported, declared and inferred occur today |
| R-M1-6 | 8, 43 | Tenant-scoped, deterministic RDF and JSON-LD export | `packages/semantic/export.py`, `GET /semantic/export` | R-M1-4 | same data gives the same bytes and hash; all formats carry the same graph | `test_export_is_deterministic_and_every_format_carries_the_same_graph` | met |
| R-M1-7 | 27, 43 | API for ontology metadata and validation, with roles, limits, audit | `apps/api/routes/semantic.py` | R-M1-6 | read-only; export audited; over-limit refused | `test_semantic_api_is_read_only_scoped_by_role_audited_and_bounded` | met |
| R-M1-8 | 32, 43 | Tenant isolation of the semantic view | RLS on mapping queries | R-M1-6 | a tenant's export holds no other tenant's identifier | `test_a_tenants_export_contains_only_its_own_records` | met |
| R-M1-9 | 28, 43 | Ontology explorer in the console, from real APIs | `apps/web/src/pages5.tsx` | R-M1-7 | browser test opens it, sees validation, downloads Turtle | `tests/e2e/flow.mjs` step "ontology explorer" | met |
| R-M1-10 | 7 | Entity fields: stable id, tenant, class, name, provenance, timestamps, schema version, evidence references, valid-from and valid-to | `core.ttl`, mapping | R-M1-4 | present where the source has them | round-trip test | partial: validity period and evidence references are defined, not populated |
| R-M1-11 | 6 | Remaining 22 ontology modules | none | R-M1-1 | as R-M1-1 per module | none | open |
| R-M1-12 | 6 | Evaluate and align with UCO, CASE, STIX, D3FEND, OSCAL and others, checking licences | `architecture-gap-analysis.md` records that it was not done | D-1, D-5 | written evaluation per standard; mappings tested | none | open |
| R-M1-13 | 8 | Neo4j projection to RDF mapping | none; RDF is built from PostgreSQL, the same source the projection uses | R-M1-4 | node and edge counts agree between the two views | none | open |
| R-M1-14 | 27 | Long-running validation as a durable job | none | outbox | see roadmap item 3 | none | open; the API refuses instead |

## Later milestones (not started unless noted)

| ID | § | Requirement group | Extends | Status |
|---|---|---|---|---|
| R-KG-1 | 8 | Projection versioning, incremental projection, reconciliation, bounded traversal, tenant-scoped templates | `packages/graph` | met before this pass |
| R-KG-2 | 8 | Snapshot identifiers, temporal filtering, confidence filtering, analytics requests | `packages/graph` | open |
| R-RET-1 | 9 | Hybrid retrieval, rank fusion, citations, abstention, evaluation sets | `packages/agents`, new `packages/retrieval` | open |
| R-NS-1 | 10 | Centralities, components, cycles, articulation points, redundancy, resilience, with declarations | `packages/network_science`, `apps/api/routes/network.py`, `tests/test_network_science.py` | partial: degree, transitive dependents, betweenness, PageRank, components, cycles, cut points, bridges, longest chain, each declared; dependents with no declared fallback reads the redundancy flag. Redundancy-aware versions of the other measures and resilience measures open |
| R-CS-1 | 11 | Availability, propagation, control-effectiveness, recovery and investment models | new `packages/complex_systems` | open |
| R-CTI-1 | 12 | Connector contract, datasets, hashes, freshness, quarantine, idempotent replay | `packages/connectors` | met before this pass for six sources, as subsets |
| R-CTI-2 | 12 | Full ATT&CK, D3FEND, ATLAS, CWE, GitHub advisories, STIX and TAXII | `packages/connectors` | blocked on D-1 for real data |
| R-TEL-1 | 13 | Three read-only telemetry parsers | `packages/connectors` | open |
| R-DET-1 | 14 | Rule metadata, evaluation, replay, reviewable proposals | `packages/detection` | met before this pass |
| R-DET-2 | 14 | Baselines and anomaly models, experimental only | `packages/detection` | open |
| R-REG-1 | 15 | Obligations, applicability, control mapping review, evidence, derived status | `packages/compliance` | met before this pass on a synthetic catalogue |
| R-REG-2 | 15 | Public catalogue import, change tracking, adapter to the Regulatory Intelligence Knowledge Graph | `packages/compliance` | blocked on D-1 and D-6 |
| R-RISK-1 | 16 | Heuristic priority kept as baseline; metrics not mixed | `packages/risk` | met before this pass |
| R-RISK-2 | 16 | Risk register, decomposition, expected loss with intervals, sensitivity | `packages/risk` | open |
| R-SIM-1 | 17 | Recorded runs, seeds, limits, distributions, comparison | `packages/risk/scenario.py`, `packages/simulation/outage.py`, `apps/api/routes/simulation.py`, `tests/test_simulation.py` | partial: one seeded model, recorded with snapshot digest, limits and an interval. Two stored runs can be compared, paired when seed and network match. More than two, and partly effective mitigations, open |
| R-DT-1 | 18 | Twin snapshots, freshness, comparison, overlays | new `packages/digital_twins` | open |
| R-AG-1 | 19 | Shared runtime, typed contracts, allow-lists, budgets, redaction, mock provider | `packages/agents` | partial: gateway and one flow |
| R-AG-2 | 20 | Retrieval pipeline with claim-to-evidence check and evaluation sets | `packages/agents` | open |
| R-ORC-1 | 21 | Agent contracts, MCP and A2A evaluation, AEGIS-T2A | none | open; blocked on D-6 for AEGIS |
| R-GOV-1 | 22 | Draft, scope, policy, simulation, review, approval, re-verification, signed export; no execution state | `packages/workflows`, `packages/policy` | met before this pass |
| R-GOV-2 | 22 | Future execution design document | `docs/governance/` | open (document only; no implementation is planned) |
| R-LRN-1 | 23 | Replay, evaluation, proposals | `packages/detection` | partial |
| R-LRN-2 | 23 | Registry, calibration, drift, champion and challenger | none | open |
| R-SEC-1 | 24 | Sector contract; healthcare, IT and energy demonstrations | none | open |
| R-ECO-1 | 25 | Integration contracts with other Applied Insight projects | none | blocked on D-6 |
| R-OPS-1 | 30 | OIDC, TLS, secrets, encryption, isolation options | settings, deployment | partial; blocked on D-2 and D-3 |
| R-OPS-2 | 30 | Image findings triage | CI reports | open; needs D-4 |
| R-OBS-1 | 31 | Dashboards, alert definitions, objectives | `infra/docker-compose.observability.yml` | open |
| R-PERF-1 | 37 | Benchmarks at 1,000, 10,000 and 100,000 assets | `scripts/perf_baseline.py` | partial: 10,000 measured; RDF export measured once at 10,000 |
| R-DOC-1 | 38 | Documentation set | `docs/` | partial: evolution and ontology sets exist; science, agents, governance, integrations and deployment sets do not |
| R-DEMO-1 | 34 | 26-step vertical demonstration | `tests/e2e/flow.mjs` | partial: the browser test covers import, matching, events, alerts, incident, graph, priority, control evidence, a mock agent summary, policy denial, simulation-only plan, second-person approval, export, audit check and second-tenant isolation, and **step 10 (RDF export and validation) since this pass**. Open: steps 11 and 12 as analytics, 14 to 16 (twin snapshot, probabilistic simulation, option comparison); step 18 exists only with the mock provider and without checked citations |
| R-NB-1 | 35 | Notebooks | none | open |
