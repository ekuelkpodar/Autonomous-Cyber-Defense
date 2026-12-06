# Implementation status

Last updated: 2026-12-06 · Gate reached: **P1 (working MVP), with the open items listed below**

Status vocabulary (from the specification): `planned` · `fixture-only` · `integrated read-only` ·
`validated` · `operationally approved`. Nothing in this repository is above **fixture-only**.

## 1. Summary

- Phase 0 and the Phase 1 vertical slice are implemented and tested: 16 of the 100 capability areas are
  `fixture-only`, 84 are `planned` (see [docs/capability-matrix.md](docs/capability-matrix.md)).
- The platform is read-only towards external systems. No connector can write anywhere and the plan
  state machine has no execution state.
- Not production-ready. Synthetic testing only; no real tenant data, no deployment, no security review.

## 2. Test results (actual, this environment)

Environment: Linux container, Python 3.13.18, PostgreSQL 16 (local), Node 22, Chromium via Playwright.

| Check | Command | Result |
|---|---|---|
| Python tests | `make test` | **55 passed, 0 failed** (about 11 s) |
| Security subset | `make test-security` | **30 passed** (25 deselected) |
| Line coverage | `pytest --cov=packages --cov=apps --cov=workers` | **93%** overall (2128 statements, 143 missed). Lowest: `connectors/safe_fetch.py` 41% (network path not exercised by tests), `core/provision.py` 58%, `workers/outbox.py` 72% (long-running loop) |
| Lint | `make lint` | ruff: all checks passed · `tsc --noEmit`: no errors |
| Web build | `npm run build` | succeeded (one bundle, 649 kB / 208 kB gzip: Cytoscape is not code-split) |
| Browser e2e | `make test-e2e` | **passed** (import → alerts → graph → incident → summary → export → denied plan → simulated plan → approval by a second user → audit → second tenant sees nothing → 100-row registry) |
| Migrations from blank | inside the pytest session fixture | downgrade to base and upgrade to head succeed |
| Demo seed / reset | `make seed-demo`, `make reset-demo` | succeeded; idempotent on re-run |
| Export verification | `scripts/verify_export.py` on the e2e bundle | manifest hashes and signature verified |

Not run: Docker Compose (`make up`, `make demo`), the GitHub Actions workflow, any load or performance
test, any dependency / secret / license scan.

### Release-gate tests from the specification

| ID | Scenario | Status | Where |
|---|---|---|---|
| T01 | Fresh checkout, compose starts, migrate, seed | **Partial**: migrate + seed verified on local PostgreSQL; Compose never started (no Docker daemon) | `tests/conftest.py`, `scripts/seed_demo.py` |
| T02 | Duplicate page / event replay | Pass | `test_ingestion.py::test_t02_*` |
| T03 | Invalid JSON, stale source, partial failure | Pass | `test_ingestion.py::test_t03_*` |
| T04 | Cross-tenant asset / graph / evidence | Pass | `test_isolation.py::test_t04_*` |
| T05 | Known synthetic alert sequence | Pass | `test_detection.py::test_t05_*` |
| T06 | Version mismatch / ambiguous inventory | Pass | `test_detection.py::test_t06_*` |
| T07 | Risk repeatability and missing input | Pass (incl. property tests) | `test_risk_graph.py::test_t07_*` |
| T08 | Graph worker crash and replay | Pass | `test_risk_graph.py::test_t08_*` |
| T09 | Injected instruction in telemetry | Pass, **against the mock provider and adversarial stub providers only** | `test_agents.py::test_t09_*` |
| T10 | Invalid agent output / provider down | Pass | `test_agents.py::test_t10_*` |
| T11 | Out of scope / OT / kill switch | Pass | `test_policy_plans.py::test_t11_*` |
| T12 | Tampered / expired / wrong-tenant approval | Pass | `test_policy_plans.py::test_t12_*` |
| T13 | Duplicate plan submission | Pass | `test_policy_plans.py::test_t13_*` |
| T14 | Dependency scenario with cycle | Pass (delivered early; spec phase P2) | `test_risk_graph.py::test_t14_*` |
| T15 | Missing / expired compliance evidence | **Not implemented**: controls and obligations do not exist yet. Only groundwork: expired evidence is flagged | — |
| T16 | Evidence export | Pass | `test_policy_plans.py::test_t16_*` |
| T17 | Browser workflow | Pass | `tests/e2e/flow.mjs` |
| T18 | Restore database and rebuild graph | **Partial**: graph rebuild from source tables passes; database dump/restore not exercised | `test_risk_graph.py::test_t18_*` |
| T19 | Role changes and revoked tokens | Pass | `test_isolation.py::test_t19_*` |
| T20 | Log and LLM payload privacy | Pass for seeded sentinels (email, password, access key, national-id pattern, bearer token) | `test_agents.py::test_t20_*` |

## 3. Deviations from the specification

| Topic | Specification | Implemented | Record |
|---|---|---|---|
| Graph store | Neo4j projection | PostgreSQL projection tables behind `packages/graph` | ADR 0002 |
| Policy | OPA/Rego | Deterministic Python engine, default deny | ADR 0003 |
| Data access | SQLAlchemy (ORM implied) | SQLAlchemy Core, explicit SQL | ADR 0001 |
| Identity | Dev identity + OIDC in deployment | Dev identity only | ADR 0004 |
| Python version | 3.12+ | Developed and tested on 3.13 only | — |
| Extra package | — | `packages/core` added for shared db / audit / outbox / case code | — |
| Not created | `packages/compliance`, `packages/sectors` | Omitted rather than left as empty stubs (P2 / P4) | — |
| Remote push | "do not push remotely without authorization" | Work was committed and pushed to the session's designated branch `claude/nice-euler-o09tq9` only, because the build container is ephemeral. No PR, no other branch | — |
| Routes | `GET /controls`, `GET /obligations` | Not implemented (P2); the UI says so | — |
| Extra routes | — | `/overview`, `/services`, `/quarantine`, `/imports`, `/action-types`, `/detection-rules`, `/tools`, `/graph/nodes`, `/graph/reconcile`, `/audit/verify`, `/admin/*`, `PATCH /incidents/{id}`, `/exports/{id}/download` | — |

## 4. Data sources and connectors

| Source | Status | Evidence |
|---|---|---|
| CISA KEV | `fixture-only` (bundled public snapshot, catalog version 2026.12.04, 1,814 entries, retrieved 2026-12-06, sha256 recorded in `fixtures/public/kev/SNAPSHOT.json`) | Contract test on the snapshot. The allowlisted live fetch was exercised **once, manually**, on 2026-12-06 and returned the same bytes; it is off by default and has no automated test |
| Synthetic advisories | `fixture-only`, clearly labelled, `FIXTURE-ADV-` ids | Used by demo and tests. The `kev_listed` flag on `FIXTURE-ADV-0001` is a synthetic stand-in, not a CISA entry |
| Tenant inventory (JSON, CSV assets) | `fixture-only` | Tests and e2e |
| Normalized events (schema 1.0) | `fixture-only` | Tests and e2e |
| NVD, EPSS, ATT&CK, D3FEND, ATLAS, SBOM, Wazuh/Zeek/Suricata, cloud, identity providers, ticketing | `planned` | Nothing implemented |

All 100 tools in the research catalog are in `catalog/tools.json`; 99 are `planned`. Evidence classes
(A/G/I) are copied from the brief as **provisional** and were not re-audited; `source_url`, `license` and
maintenance status are left empty until verified against primary sources.

## 5. Known limitations and unresolved risks

Security
1. A stolen application database credential can read every tenant (RLS guards against application bugs,
   not credential theft). Sensitive deployments need per-tenant databases or credentials.
2. The audit hash chain does not stop the database owner from rewriting history; no external retention.
3. Export signatures are HMAC with a shared key (integrity, not third-party-verifiable origin).
4. No TLS, encryption at rest, secret manager, CSP header, egress restriction, SBOM, dependency or
   secret scanning. Rate limiting is per process.
5. Redaction before model calls is pattern-based; it will miss names and free-text personal data.
6. Evidence files are written to a local directory unencrypted.

Correctness and scale
7. Vulnerability matching works only for advisories that declare vendor/product/version ranges, which
   today means the synthetic fixtures. Real KEV entries carry no version data, so **no real CVE can be
   matched to inventory yet** (needs NVD CPE applicability).
8. `auth-failure-burst` uses tumbling windows: a burst split across a 10-minute boundary can be missed.
9. Detection rules, thresholds and the priority formula have not been evaluated against real analyst
   dispositions; false-positive rates are unknown.
10. Graph projection and finding matching recompute a whole tenant per change. No performance numbers
    exist: the p95 targets (500 ms reads, 2 s graph) and the 10,000-asset / 100,000-event baseline were
    **not measured**.
11. `control_gap` is supplied only when an analyst confirms a drift alert; there is no control catalog.
12. Emergency stop currently changes only the recorded denial reason, because no external action exists.

Operations
13. Docker Compose, Dockerfile and the CI workflow are untested.
14. No OpenTelemetry, metrics endpoint, backup/restore drill, or retention/deletion job.
15. No production sign-in exists (OIDC is planned), so the platform cannot be deployed for real use.
16. The agent path has only a deterministic template; no model has been evaluated.

## 6. Next prioritized backlog

| # | Item | Capability IDs | Why first |
|---|---|---|---|
| 1 | Run `make demo` under Docker and the CI workflow; fix whatever breaks | T01 | Closes the only partially verified P1 gate |
| 2 | Measure API and graph latency on a generated 10k-asset / 100k-event dataset; make projection incremental if needed | 097, 010 | Replaces targets with measurements |
| 3 | NVD CVE API 2.0 connector (offline snapshot + rate-limited live) and CPE applicability matching; EPSS | 006, 036, 040 | Makes real vulnerability matching possible |
| 4 | Controls, obligations and evidence states (`not assessed / unknown / pass / fail / exception / expired`) + T15 | 081–083 | First regulatory-intelligence slice |
| 5 | ATT&CK (versioned STIX subset) and D3FEND import with provenance; technique ↔ countermeasure edges | 006, 010, 096 | Highest-priority catalog items after KEV |
| 6 | CycloneDX SBOM import with purl validation | 066, 067 | Real component inventory source |
| 7 | CI security gates: dependency audit, secret scan, SBOM, license check | — | Required release gate not yet present |
| 8 | OpenTelemetry traces and metrics (ingestion lag, backlog, projection delay, policy denials) | — | Observability gap |
| 9 | Evaluate OPA/Rego side by side on the existing policy test matrix | 085 | Resolves ADR 0003 |
| 10 | Sliding-window option for the burst rule; record analyst dispositions as labelled data | 004 | Detection quality |
| 11 | OIDC sign-in, tenant administration, asymmetric export signing, backup/restore drill | — | Phase 3 entry criteria |

Phases P2–P4 should not start until items 1–2 are done.
