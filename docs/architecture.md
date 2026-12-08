# Architecture and implementation plan

Status: reflects the code in this repository at the P1 gate (2026-12-06). Where the code deviates from
the specification's default stack, the deviation is listed here and justified in a decision record.

## 1. Repository audit (Phase 0)

The repository was empty at the start (no commits, no README, no code). There were therefore no existing
interfaces to preserve. The AEGIS-T2A, Regulatory-Intelligence-Knowledge-Graph and critical
infrastructure projects named in the specification were **not available** in this environment and were
not inspected; nothing from them is reused and no compatibility is assumed.

Environment constraints that shaped the first slice:

| Constraint observed | Consequence |
|---|---|
| PostgreSQL 16 available locally | Used for real, including row-level security tests |
| No Docker daemon | Compose and Dockerfile written but not executed |
| No OPA | Policy is a Python engine by owner decision (ADR 0003). Neo4j was added later and is now the graph store (ADR 0002) |
| CISA KEV feed reachable | Real public snapshot bundled with provenance |
| No model API key (by design) | Deterministic mock provider only |

## 2. System overview

```text
 Browser (React console)
        |  HTTPS, bearer token, tenant from verified session only
 FastAPI /api/v1  -- request size limit, rate limit, structured errors, request id
        |  authorize(role, permission)  -> default-deny policy engine
        |  tenant_conn(): non-owner DB role + SET app.tenant_id  (RLS on every tenant table)
 PostgreSQL 16  (system of record)
   domain tables | reference namespace (public / synthetic) | audit_log (append-only, hash chain)
   outbox (written in the same transaction as the change)
        |
 Outbox worker (leases, retries with backoff, dead-letter)
   detect.events | detect.findings | risk.recompute | graph.project
        |
 Neo4j  (rebuildable graph projection, tenant-scoped by query template)

 Agent gateway (no tools) -> mock provider         Evidence store: local volume, sha256-addressed
 Plan workflow: DRAFT -> VALIDATED -> SIMULATED -> REVIEW_REQUIRED -> APPROVED -> VERIFIED_SIMULATION
```

The cybernetic loop from the specification maps to code as: observe (`connectors/ingest.py`,
`connectors/feeds.py`) → normalize (`domain/contracts.py`) → understand (`detection/`, `graph/`) →
prioritize (`risk/`) → propose (`agents/`, `workflows/plans.py`) → authorize (`policy/`) → simulate and
verify (`workflows/plans.py`). "Execute" does not exist.

## 3. Stack decisions versus the specification

| Concern | Specification default | Implemented | Why |
|---|---|---|---|
| API | Python, FastAPI, Pydantic, SQLAlchemy, Alembic | As specified (SQLAlchemy Core with parameterized SQL, no ORM) | ADR 0001 |
| Durable state | PostgreSQL, RLS, outbox | As specified | — |
| Graph | Neo4j projection | Neo4j 5.26 Community behind `packages/graph`; isolation by fixed templates and tests | ADR 0002 |
| Search | PostgreSQL full-text | As specified (`events.search` tsvector) | — |
| Jobs | Outbox + worker leases | As specified | — |
| Policy | OPA/Rego | Deterministic Python engine, same decision contract | ADR 0003 |
| Web | React, Vite, TypeScript, Cytoscape.js | As specified | — |
| Artifacts | Local volume, S3-compatible interface | Local volume only | S3 interface deferred to P3 |
| Identity | Seeded dev identity; OIDC in deployment | Dev identity only; production refuses it | ADR 0004 |
| Runtime | Docker Compose | Written, untested here; local PostgreSQL path verified | No Docker daemon |
| Observability | OpenTelemetry, metrics | Structured request logs and health endpoints only | Deferred; listed as a gap |
| Semantics | RDF, OWL, SHACL | Draft Turtle modules in `ontologies/`, read with RDFLib and checked with pySHACL in process; PostgreSQL rows are mapped to RDF on request by `packages/semantic`. No triple store, no SPARQL endpoint | [ontology-architecture.md](ontology/ontology-architecture.md) |
| AI | Provider-neutral, disabled by default, mock | Mock provider only | No approved provider |

## 4. Data model

All tenant tables carry `id, tenant_id, created_at, updated_at, version, provenance`. Reference data
(`vulnerabilities`, `reference_datasets`) lives in a shared namespace with `namespace` =
`public` or `synthetic` and holds no tenant data. Dataset rows record source id, version, retrieval
time, source modification time, parser version, sha256, license and classification.

Entities implemented: Tenant, User, Asset, BusinessService, Identity, SoftwareComponent, Vulnerability,
VulnerabilityFinding, Event, Quarantine, ImportJob, Alert, Incident (+timeline), Evidence,
RiskAssessment, RiskScenario, ActionPlan, PlanReview, AgentRun, Export, ConnectorState, AuditLog, Outbox,
Control, Obligation (+ reviewed mappings to controls), ControlEvidence (review record linking evidence to
a control), ControlException. Not yet modelled: ThreatTechnique, Countermeasure, Indicator (Phase 2).

A control's status (`not assessed`, `unknown`, `pass`, `fail`, `exception`, `expired`) is not a column. It
is derived on every read by `packages/compliance/status.py` from review records and evidence validity,
so evidence that expires stops counting without a job. The graph carries `Obligation -REQUIRES-> Control`
for reviewed mappings and `Evidence -SUPPORTS / CONTRADICTS-> Control` for accepted evidence, but never
the status itself.

### Graph semantics implemented

`Asset-HOSTS->SoftwareComponent`, `Asset-HAS_FINDING->VulnerabilityFinding`,
`VulnerabilityFinding-REFERENCES->Vulnerability`, `Asset-SUPPORTS->BusinessService`,
`BusinessService-DEPENDS_ON->BusinessService`, `Identity-AUTHORIZED_FOR->Asset`,
`Event-OBSERVED_ON->Asset`, `Alert-DERIVED_FROM->Event|VulnerabilityFinding`, `Alert-RAISED_ON->Asset`,
`Incident-CONTAINS->Alert`, `ActionPlan-TARGETS->Asset`.

Every edge carries `confidence`, `asserted` (false = inferred), `observed_at`, `valid_from`, `valid_to`,
`inference_rule_version` and provenance. Queries are typed templates with hop bound (default 3, max 5),
edge limit (default 100, max 500) and a 2 s statement timeout. No caller-supplied query language exists.

## 5. Tenant isolation

1. The API connects as `acip_app`, a non-owner role without `BYPASSRLS`.
2. Each request opens one transaction and sets `app.tenant_id` from the verified token; role and status
   are re-read from the database on every request.
3. Every tenant table has `ENABLE` + `FORCE ROW LEVEL SECURITY` with `USING` and `WITH CHECK` on
   `tenant_id = app_current_tenant()`. With no tenant set, queries return nothing.
4. Three tables (`users`, `tenants`, `outbox`) are `ENABLE` but not `FORCE`, so two narrow
   `SECURITY DEFINER` functions (`auth_lookup_user`, `claim_outbox`) can work; the app role itself is
   still bound by RLS on them.
5. Unauthorized objects return 404, identical to a missing object.

## 6. Detection and risk

Rules (`packages/detection/rules.py`), each versioned with a dedup key of
tenant + rule version + asset + window + attributes:

| Rule | Fires when |
|---|---|
| `auth-failure-burst@2` | ≥5 authentication failures on one known asset within any 10 minutes of event time (sliding; high at ≥20). Failures less than 10 minutes apart form one episode with one alert, found again by time overlap so late events update it; episodes joined by late events are merged |
| `kev-finding@1` | a confirmed (not candidate) finding references a KEV-listed vulnerability |
| `control-drift-reported@1` | a source explicitly reports drift of a named control on a known asset |

Windows are recounted from stored events, so late arrivals update the existing alert.

Priority score = `100 × (0.25 severity + 0.25 exploitability + 0.20 criticality + 0.15 exposure + 0.15
control gap)`, inputs in [0,1]. Missing inputs are reported; weights are renormalized only when ≥50% of
weight is present, otherwise no score is produced. KEV is a separate flag and never changes the number.
It is a review-ordering heuristic, not a probability.

## 7. Control plane

Policy classes R0–R4. The MVP ceiling is R2 (internal, application-only mutations). R3 (external change)
is always denied; R4 is prohibited. Independent rules deny OT/safety-critical targets, out-of-tenant
targets and anything external while the emergency stop is active; tests prove those rules still deny
even if the ceiling were raised.

Approval binds to a sha256 digest over the plan, scope hash, policy version, expiry and simulation
result. Any change invalidates it. Author and approver must differ. After approval the simulation is
re-run and must match, giving `VERIFIED_SIMULATION`. No execution state exists in the state machine.

## 8. Implementation plan

| Step | Scope | State |
|---|---|---|
| P0 | Repo audit, ADRs, threat model, capability and tool registries, fixture design | Done |
| P1.1 | Tenant persistence, RLS, auth, audit | Done |
| P1.2 | Ingestion, quarantine, public KEV snapshot, synthetic advisories | Done |
| P1.3 | Version-aware findings, deterministic detection | Done |
| P1.4 | Graph projection and bounded queries, risk scoring, scenarios | Done |
| P1.5 | Incident workspace, evidence, export | Done |
| P1.6 | Agent gateway (mock), policy engine, plan workflow | Done |
| P1.7 | Browser e2e, docs, hardening | Done, with the open items in IMPLEMENTATION_STATUS.md |
| P2 (next) | ATT&CK / D3FEND import, SBOM (CycloneDX), OpenTelemetry | Started: controls and obligations with evidence states (T15), NVD CPE applicability and EPSS (bundled subsets), CycloneDX SBOM import, and ATT&CK / D3FEND subsets are done. OpenTelemetry is not started |

## 9. Known structural limitations

- The graph projector writes only differences, but still reads a tenant's whole desired graph to find
  them (about 3 s per change at 10,000 assets; see [performance.md](performance.md)).
- `match_findings` indexes advisories by product but re-reads every component of the tenant on each run.
- The inline worker shares the API process in development; run `make worker` separately otherwise.
- The RDF view is built in memory per request and is not stored: an export is refused above 2,000 records
  of any kind and validation above 20,000 triples; larger tenants use `scripts/rdf_export.py`.
- Rate limiting is in-process memory and does not coordinate across replicas.
