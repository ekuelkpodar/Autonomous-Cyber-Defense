# Repository audit (M0)

Audit date: 2026-12-08. Subject: the "Master Architecture, Engineering and Implementation Directive"
received on that date, measured against the repository as it stood before any work on it.

## State at the start

| Item | Value |
|---|---|
| Branch | `claude/nice-euler-o09tq9` (the only remote branch; it is the default branch) |
| Commit | `7fa1dd9` |
| Working tree | clean |
| Commits | 39 |
| Python | 3.13, FastAPI, SQLAlchemy Core, Alembic, 21 direct requirements, 51 locked packages |
| Web | React, TypeScript, Vite; 9 source files, about 1,560 lines |
| Migrations | 19 (`0001` to `0019`), 47 tables in the test database |
| API | 85 paths under `/api/v1` before this work |
| Tests | 24 test modules; 226 tests |
| Capability catalogue | 100 areas: 20 `fixture-only`, 80 `planned`, none higher |

Runtime services available in the authoring container: PostgreSQL 16 (local), Neo4j 5.26 Community
(Docker), Docker 29 with buildx, Node 22, Chromium with Playwright. No paid service, no model API
key, no identity provider, no object store, no metrics backend.

## Baseline checks (actual results)

| Check | Result |
|---|---|
| `make lint` | passed |
| `make test` | **226 passed** once Neo4j had finished starting. The first run began while Neo4j was still starting and 2 tests failed with `ServiceUnavailable`; both passed when rerun. That is an environment start-up race, not a code defect, and it is recorded here so nobody reads the first number as a regression |
| `make test-security` | 34 passed, 192 deselected |
| `make test-e2e` | passed |
| CI on `7fa1dd9` | green (jobs `test`, `supply-chain`, `compose`) |

## What works (tested on synthetic data; nothing is above fixture-only)

- **Ingestion**: asset inventory, normalized events, CycloneDX and SPDX SBOMs with quarantine,
  deduplication, provenance and import jobs. Reference feeds for KEV, NVD, EPSS, OSV (operator files
  only), ATT&CK and D3FEND, each a bundled subset or synthetic fixture.
- **Matching and detection**: CPE and package-URL matching with version ordering for four schemes;
  three deterministic rules; analyst labels; rule evaluation; read-only replay; recorded rule-change
  proposals decided by a second person.
- **Graph**: Neo4j projection (version `projection-3.3`) with whole-tenant and owner-scoped
  reconciliation, typed query templates, bounded traversal, reconcile report.
- **Risk**: explainable heuristic priority; a deterministic what-if over service dependencies.
- **Compliance**: controls, obligations, evidence with independent review, statuses derived on read.
- **Workflow and policy**: plan state machine with no execution state, Python policy engine,
  separation of duties, emergency stop, signed evidence export.
- **Agents**: provider-neutral gateway with a mock provider, redaction, typed contracts.
- **Operations**: hash-chained audit log, optional anchors outside the database, retention with legal
  hold, restore drill, OpenTelemetry with an attribute allow-list, digest-pinned images, SBOM, licence
  gate, image scans in CI.

## Partly implemented

| Area | What exists | What is missing |
|---|---|---|
| Simulation | one deterministic dependency what-if in `packages/risk/scenario.py` | Monte Carlo, distributions, recorded runs, limits per run |
| Agents | gateway, mock provider, one summarising flow | retrieval, citations checked against evidence, evaluation sets, more than one role |
| Regulatory | tenant-entered obligations with applicability review | any imported public catalogue, change comparison |
| Threat knowledge | ATT&CK and D3FEND subsets, rule "resembles" mapping | full imports, ATLAS, CWE, STIX |
| Observability | traces and metrics emitted | dashboards, alert rules, objectives |
| Production hardening | fail-closed production settings | OIDC, TLS, secret manager, encryption at rest, per-tenant credentials |

## Not present at all before this work

Ontology artefacts, RDF, SHACL, semantic mappings; network-science analytics; complex-systems models;
digital twins; vector or hybrid retrieval; telemetry adapters for named products; sector extensions;
integrations with other Applied Insight projects; notebooks.

## Obsolete or inconsistent items found

- `docs/architecture.md` section 3 lists "RDF/OWL + SHACL export when semantic integration needs it"
  as deferred. This work starts it; the document is updated.
- `IMPLEMENTATION_STATUS.md` header still said "fourth pass"; updated.
- The catalogue file had no entry for area 096 (ontologies), so it was `planned` by default. Correct at
  the time; changed to `fixture-only` by this work, with limits.
- No code was found that contradicts `CLAUDE.md`.

## Dependencies between parts (what must not be broken)

```mermaid
flowchart LR
  ING[connectors and ingest] --> PG[(PostgreSQL, canonical, RLS)]
  PG --> OUT[outbox worker]
  OUT --> DET[detection] --> PG
  OUT --> RISK[risk] --> PG
  OUT --> PROJ[graph projection] --> NEO[(Neo4j, rebuildable)]
  PG --> COMP[compliance status, derived on read]
  PG --> SEM[semantic mapping, derived on request]
  SEM --> RDF[RDF export and SHACL report]
  NEO --> GQ[typed graph queries]
  PG --> API[FastAPI /api/v1] --> WEB[React console]
  GQ --> API
  RDF --> API
  POL[policy engine] --> API
  API --> AUD[audit chain] --> PG
```

## Performance bottlenecks known today

See `docs/performance.md`. In short: single-node measurements only; whole-tenant projection for some
change types; SHACL validation is slow (about four minutes for a 10,000-asset tenant), so the API
validates small tenants only.

## What can be extended without duplication

| Directive area | Extend this, do not add a parallel one |
|---|---|
| Threat intelligence connectors | `packages/connectors` (typed contract, datasets, freshness) |
| Telemetry adapters | `packages/connectors/ingest.py` event contract and quarantine |
| Knowledge graph | `packages/graph/projection.py` source queries with `owner` |
| Network science | read the same PostgreSQL source rows the projection reads |
| Simulation | `packages/risk/scenario.py` |
| Regulatory | `packages/compliance` |
| Agents | `packages/agents/gateway.py` |
| Decisions | `packages/workflows/plans.py`, `packages/policy` |
| Learning | `packages/detection/evaluation.py`, `replay.py`, `proposals.py` |
