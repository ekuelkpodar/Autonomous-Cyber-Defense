# AI defense expansion: report

The report the directive asks for in its section 41, as of 2026-12-30 (migration head 0051).
The work is not finished: section 21 lists what is not built and why. Every figure here comes from a run or a query
named next to it; nothing is estimated.

How far each thing has gone is stated in these words only:

| Word | Meaning here |
|---|---|
| Implemented | Working code on the branch, reachable through the API or a script |
| Tested on fixtures | Automated tests pass on synthetic records |
| Tested in integration | Exercised through the API with PostgreSQL and Neo4j running, and through the console in a browser run |
| Independently validated | **Nothing.** Nobody outside the session has reviewed or tested any of it |
| Operationally approved | **Nothing.** No approval for operation is recorded anywhere |

## 1. Executive summary

The existing platform already recorded AI agents, their tools, grants and events, and decided each request an agent
runtime sends to it. Under the directive it gained a way to respond: four local, reversible containments of one
agent, each needing evidence, a stored what-if, a second person, a lease and a verification by someone else; a table
that sets how much may happen without a person; a registry of 80 AI risk categories whose states are derived from
tests; stored versions of the ATLAS list; and broad generated and swept tests, which found and fixed several defects.
Everything acts on this application's own decisions and database. Nothing reaches an agent runtime, a model provider
or any external system, and no external write path exists.

## 2. Baseline repository state

Commit `54d79d5`, migration head 0036, 530 tests passing, 113 in the security subset, browser run passing, lint
clean (`ai-defense-baseline.md`). The AI inventory, event intake, the pure decision function, signed machine
batches, rules AI-01 to AI-11, the what-if model, the graph and RDF views and the export already existed.

## 3. Implemented capabilities

All are implemented, tested on fixtures and tested in integration; none is validated or approved.

- Local containment of one agent, four actions: pause, suspend one delegation, block one tool, hold for review.
- Autonomy table (A0 to A4 in use; A5 and A6 unavailable) asked at proposal and at apply.
- Response stage of an incident, derived on read; coded disposition; a close guard.
- AI risk registry: 20 domains, 80 categories, states derived from named controls; coverage read; tenant statements.
- Stored framework versions (ATLAS) from operator files, with quarantine, history and comparison.
- Tenant-stated category mappings, proposed by one person and reviewed by another.
- Optional request rate per delegation.
- Three more declared component kinds (vector index, pipeline, inference endpoint): metadata only, nothing connects to them.
- Five more read-only specialists (17 of 20 entries have a tested handler).
- A sixth what-if kind (one tool unavailable to one agent).
- A read-only operator check for rows that reference another tenant's row.

## 4. Architecture changes

None to the structure. New modules sit inside `packages/aigov` and follow its rules: `decide()` stays pure,
containment is a fact `service.resolve` reads, and `containment.py` may import `service` but not the reverse.

## 5. Files created

55, listed by `git diff --name-status 54d79d5 HEAD`. Code: `apps/api/routes/ai_containment.py`;
`packages/aigov/{autonomy,containment,domains,fwversions,mappings,response}.py`;
`scripts/{ai_scale_perf,check_tenant_references,framework_import}.py`; migrations 0037 to 0051; 15 test files
(and `tests/test_body_properties.py`); `docs/ai-defense/` (9 pages) and six tracking files here.

## 6. Files modified

42 at the same comparison. Chiefly `packages/aigov/{decide,service,whatif,contracts,specialists,rules}.py`,
`apps/api/routes/ai.py`, `apps/web/src/pages7.tsx`, `packages/workflows/plans.py` (the defect in section 18),
`tests/e2e/flow.mjs`, `schemas/openapi.json`, `CLAUDE.md`, `README.md`, `IMPLEMENTATION_STATUS.md`.

## 7. Database migrations

0037 containments; 0038 framework versions; 0039 incident disposition code; 0040 delegation suspension; 0041
delegation rate; 0042 category mappings; 0043 and 0044 event indexes; 0045 component kinds; 0046 category
statements; 0047 review digest index; 0048 verifier check; 0049 decision time indexes; 0050 tool block; 0051 hold
for review. Each new tenant table has row-level security forced with the one policy (checked from the catalog).

## 8. APIs added

20 routes (189 to 209), compared from `schemas/openapi.json`: `/ai/containment` (list, actions, one record,
propose, decision, apply, release, verify, withdraw), `/ai/autonomy`, `/ai/coverage/domains`,
`/ai/coverage/mappings` (list, propose, review, withdraw), `/ai/coverage/statements` (list, state),
`/ai/frameworks/versions` (list, compare), `/incidents/{id}/ai-response`.

## 9. Frontend features

In the existing console (`pages7.tsx`): containment view with the four actions and their steps, autonomy table,
risk registry with every dimension against its denominator, framework versions, category mappings and statements,
the what-if for one agent, the review list's "held because" column. The browser run walks them.

## 10. Knowledge graph extensions

None under this directive. The graph and RDF view were widened before it (owner decision of 2026-12-22). A
containment, decision or event is deliberately not a node.

## 11. Framework coverage

ATLAS: identifiers and names of one bundled version, stored versions from operator files. ATT&CK, D3FEND, NVD, EPSS,
KEV: bundled subsets. OWASP and NIST: identifiers and titles. Of 80 categories, 18 reach a published framework
through a rule link; every such link stays `proposed` until a person reviews it. No alert is mapped to an ATLAS
technique. Nothing is worded as conformance.

## 12. Detection capabilities

Of 16 AI rules, three raise alerts (AI-01, AI-02, AI-04), ten are evaluated in shadow and raise nothing, and three
(AI-13 to AI-15) are not evaluated for lack of inputs.
26 of 80 categories have a detection control tested on fixtures; 54 have none. No statistical, graph or learned
detector raises anything. No precision or recall has been measured.

## 13. Prevention capabilities

A policy decision per request sent to this service (identity, tool version, delegation, classification,
destination, call budget, optional rate, containments). 25 of 80 categories have a prevention control tested on
fixtures. It prevents nothing for an agent that does not ask.

## 14. Containment capabilities

The four actions of section 3, in LOCAL_ENFORCE only. 9 of 80 categories have a containment control. Not available
for an agent on an OT or safety-critical asset (AD-9). No rule, score, model or job can propose, authorize, apply
or extend one.

## 15. Recovery capabilities

Release of a containment with a check that requests are decided as before; verification by another person; memory
rollback and document revocation by a person (existing). 11 of 80 categories have a recovery control.

## 16. Network science capabilities

Unchanged: exact measures on the asset dependency snapshot. AI records are not a layer of them (owner decision
open).

## 17. Simulation capabilities

Six what-if kinds over declared AI records, pure and deterministic, stored with model version and snapshot.
Recovery time, reachability and service impact are reported as unknown. A result is not a prediction.

## 18. Actual test results

At the last full run (2026-12-31): `make test` 604 passed, 0 failed, 0 skipped;
`make test-security` 158 passed (446 deselected); `make test-e2e` passed at the last commit that changed the
console; lint clean. Every run is listed in `ai-defense-test-results.md`. Defects the new tests found, all fixed:
a second review opened by a repeated request; a repeat denied for the budget's last call; rule evaluation and the
component view comparing against the first 5,000 rows only; reads cut at a cap without saying so; `POST /plans`
storing another tenant's incident id and failing on an unknown one; `POST /agent-runs` doing the same for an alert
triage that also named an incident (found by a random round of generated bodies); a server error for an empty filter
value on `GET /ai/coverage/domains` (found by generated reads); reference readers (OSV, ATT&CK, KEV, NVD, the
framework file) that stopped a whole load on one malformed record or would have failed at the write on text with a
NUL character (found by generated damage to reference files). Damaged copies of the operator documents of 20
importers found nothing. Sweeps of permissions, parameters, tenant
references and reads found nothing further, which does not show that nothing remains.

## 19. Actual benchmark results

One machine, 4 CPUs, synthetic records, in-process calls (`docs/performance.md`): at 10,000 agents and 1,000,000
events, intake 2,901 events/s from one client; a decision 19.1 ms median and 29.0 ms at the 95th percentile; the
overview 44.1 ms median after a fix (1,141 ms before). In a separate run with small tenants in the same large
database, four processes made about 246 decisions/s. These are measurements,
not capacity statements.

## 20. Known limitations

`docs/ai-defense/limitations.md`. The main ones: only requests sent to the service are decided; all records are
synthetic; no detection quality is measured; a pause stops nothing outside this service; nothing is validated or
approved.

## 21. Remaining implementation backlog

`ai-defense-backlog.md`. Waiting for an owner decision: a tool denied to every agent, document and memory
quarantine, AI records in the network measures, any AI risk score, the AEGIS-T2A adapter, moving any shadow rule to
alerting. Not built for lack of records or inputs: token, cost and time budgets, vector index versions, memory
tiers, GPU and session records. Not built at all: ATLAS mitigations and case studies, STIX, most of the 40 named
specialist roles.

## 22. Local installation commands

`make bootstrap`, `service postgresql start`, `make neo4j`, `make migrate`. Details in `README.md` and
`docs/runbook.md`.

## 23. Demonstration commands

`make demo-ai` seeds the synthetic freight-agent scenario into two tenants; `make api` and the console at
`http://localhost:8000`. The 24-step walk of the first vertical slice is `tests/test_ai_defense_slice.py`.

## 24. Deployment requirements

Unchanged from `docs/runbook.md`: PostgreSQL 16, Neo4j 5.26, images pinned by digest. New for an existing
database: `alembic upgrade head` to 0051, then `make check-tenant-references` once. Nothing was deployed and no
release was published.

## 25. Independent validation requirements

Before any use outside a demonstration, someone other than the authors should: review the decision function and
the containment workflow against the invariants in `security-invariants.md`; rerun the sweeps against a deployed
instance; test tenant isolation with their own method; measure the rules on representative labelled data; review
the autonomy table and the numbers in AD-3; and decide the open items in `ai-defense-decisions.md`.
