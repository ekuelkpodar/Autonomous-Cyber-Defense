# Progress log

Newest first. Each entry says what was done, what was verified and what the next session should do.

## 2026-12-08: M0 complete, M1.1 (first semantic slice) complete

**Done**

- M0 documents: audit, gap analysis, roadmap, traceability, invariants (this folder).
- Six draft ontology modules in Turtle under `ontologies/`, version 1.0.0: core, asset,
  vulnerability, business service, evidence, security control. 18 classes, 64 properties, 24
  controlled-vocabulary concepts, 13 SHACL node shapes.
- `packages/semantic`: registry, deterministic mapping (`semantic-mapping-1.0`) for seven record
  kinds and six relationships, RDF export (Turtle, JSON-LD, N-Triples), SHACL validation, self-check.
- API: `GET /ontologies`, `/ontologies/{id}`, `/semantic/mappings`, `/semantic/summary`,
  `/semantic/validate`, `/semantic/export`. All read-only; the export is audited.
- Console: Ontology explorer page.
- `scripts/rdf_export.py`, `make ontology-validate`, `make ontology-export`.
- Capability 096 moved from planned to fixture-only, with its limits.

**Verified (actual results)**

- `make lint` passed. `make test`: 237 passed (226 before, 11 new). `make test-security`: 36 passed.
  `make test-e2e` passed, including the new explorer step. `make ontology-validate`: 29 checks passed.
- One measurement on a 10,000-asset synthetic tenant: 479,771 triples; build 16 s; Turtle 19 s
  (30 MB); validation 243 s; peak memory 1.2 GB. Hence the request limits.

**Not done, and why**

- No alignment with UCO, STIX, D3FEND or OSCAL: needs the specifications read and their licences
  checked; nothing was fetched.
- Sixteen of the directive's entity kinds are not mapped yet (events, alerts, incidents, identities,
  obligations, techniques, plans, risk records and others).
- Milestones M2 to M9 are not started in this pass.

**Next session, in order**

1. M3.1 network-science core (roadmap backlog item 1). Start from the rows behind the `SUPPORTS`
   and `DEPENDS_ON` source queries in `packages/graph/projection.py`; do not read Neo4j for analytics
   until a tenant-scoped snapshot template exists.
2. M1.3 map the remaining graph entities.
3. M1.4 validation as a durable job.

**Open decisions**: D-1 to D-8 in `implementation-roadmap.md`.
