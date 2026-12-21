# AI governance programme: checkpoint

Source request: "Autonomous Cyber Defense 2.0" implementation prompt (2026-12-20). This file is the
continuation record for that work. Guide: [docs/ai-governance.md](../ai-governance.md). Decision:
[ADR 0006](../decisions/0006-ai-action-authorization.md).

## M0 Baseline (2026-12-20, before any change)

- Branch `claude/nice-euler-o09tq9`, clean working tree, migration head 0021.
- `make lint` passed. `make test`: 319 passed, 0 failed, 0 skipped (186 s). No pre-existing failure.
- Architecture as in [docs/architecture.md](../architecture.md): FastAPI, PostgreSQL 16 with forced
  row-level security as the system of record, Neo4j projection, outbox worker, React console.
- Compatibility plan: add, do not change. New tables behind a new migration; a new package
  (`packages/aigov`) that the existing policy engine, detection and agent gateway do not import; one new
  registered action; default mode `OBSERVE`, in which existing flows behave as before.
- Risks named at the start: the request is far larger than one session; no agent runtime, sensor or
  sibling repository is available, so everything is fixture-level; role names in the request do not exist here.

## Milestone status

| Milestone | Status | Evidence |
|---|---|---|
| M0 Baseline | done | this section |
| M1 Freight demonstration | done on synthetic data | `make demo-ai`; `tests/test_ai_governance.py`; browser steps "AI activity: ..." in `tests/e2e/flow.mjs` |
| M2 Authorization | mostly done | delegation chain, budgets, reviews, manifest pinning, modes, local demo tool, all tested. Collectors have a machine credential and signed batches (D-13). Open: a machine credential for the agent runtime that asks for decisions, policy history |
| M3 AI data security | mostly done | structured claim check (`tests/test_retrieval.py`); migration 0024; `packages/aigov/datasec.py` (retrieval checked twice, memory revisions), `packages/aigov/supply.py` (components, provider view); `apps/api/routes/ai_data.py`; `tests/test_ai_data.py`; rules AI-07, AI-08, AI-12. ML-BOM reading (`mlbom.py`, `tests/test_ai_mlbom.py`) and document access history (migration 0027). Open: SPDX 3 AI profile |
| M4 Monitoring | done for the inputs that exist | event import, coverage, thirteen of sixteen rules evaluated read-only, destination history (migration 0023), usual ranges (`packages/aigov/baselines.py`), related records (`packages/aigov/correlate.py`). Open: three rules without inputs (AI-13 to AI-15), evaluation on labelled data, replay against an earlier policy version |
| M5 Resilience | mostly done | `projection-3.4`, ontology module `ai`, `packages/aigov/whatif.py`, migration 0025, `tests/test_ai_graph.py`, `tests/test_ai_whatif.py`, grant history (migration 0026); open: observed-use edges, probabilistic trials |
| M6 Governance | mostly done | specialist registry (12 of 16 wired), framework references (proposed links only), 16 sector profiles (16 exercised), 5 proposed contracts and an inert export; open: console reorganisation, link review workflow |
| M7 Release review | done for what can be measured here | clean-database migration check, `scripts/ai_perf.py`, subcapability review; nothing is production-ready |

## Implemented paths

- `migrations/versions/0022_ai_governance.py`: ten tenant tables, RLS forced, FK indexes, append-only grants.
- `packages/aigov/decide.py` (pure decision), `contracts.py` (strict inputs), `service.py` (resolve facts,
  evaluate, budgets, reviews, events, run view, coverage), `demo.py` (freight scenario).
- `packages/aigov/rules.py`: sixteen rule records and their read-only evaluation.
- `packages/aigov/baselines.py`, `packages/aigov/correlate.py`, `migrations/versions/0023_ai_destination_history.py`.
- `apps/api/routes/ai.py`: 23 routes. `apps/web/src/pages7.tsx`: AI activity page.
- `scripts/seed_ai_demo.py`, `make demo-ai`, `fixtures/synthetic/freight_inventory.json`.
- Existing files touched: `apps/api/main.py`, `apps/api/settings.py` (mode), `packages/policy/engine.py`
  (three permissions), `packages/policy/registry.py` (action `pause_agent_workflow_review`, registry 2026.12.2),
  `packages/workflows/plans.py` (service impact for the new action), `packages/core/provision.py`,
  `scripts/e2e.sh`, `scripts/e2e_prepare.py`, `tests/test_isolation.py`, `tests/e2e/flow.mjs`.

## Traceability

| Threat | Event source | Control | Rule | Test | Console view | Limitation | Owner |
|---|---|---|---|---|---|---|---|
| Restricted data sent to an unapproved destination | proposal to `POST /ai/decisions` | deny on classification and destination facts | AI-04 (alert from the decision) | `test_freight_scenario_decides_every_case_*`, `test_policy_table` | AI activity, Decisions; Alert triage | decides only what is sent to it | unassigned |
| Tool used outside the delegated task | proposal | effective grant check | AI-02 (alert from the decision) | `test_policy_table` | Decisions | a denied attempt, not observed use | unassigned |
| Injected instructions in a document | `document.retrieved` with `content_flags` | flags are never an input | none | `test_the_decision_does_not_depend_on_the_content_flag` | run timeline ("advisory") | no content inspection at all | unassigned |
| Tool or model revision changed | proposal (reported version and digest) | pinning | AI-06 (shadow) | `test_revocation_and_a_changed_manifest_*` | Agents and tools | caller-reported values | unassigned |
| Approval reuse | review | digest binding, single use, re-evaluation | none | `test_review_releases_one_identical_request_once_*` | Reviews | four-hour expiry is a default, not an owner decision | unassigned |
| Budget overrun | proposal | atomic reservation | AI-09 (shadow) | `test_concurrent_requests_at_the_last_budget_unit_*` | Decisions, Delegations | counts calls only: no token or cost budget | unassigned |
| Action after a denial, by another route | `tool.result_observed` | none: stated as a gap | AI-10 (shadow) | `test_run_view_separates_*` | run "What the record does not show" | needs a sensor that reports results | unassigned |
| Collector silent | `sensor.heartbeat` | coverage state | AI-16 (shadow) | `test_run_view_separates_*` | Coverage | 15-minute threshold is a default | unassigned |
| Cross-tenant read | any | RLS on all ten tables | none | `test_two_tenants_with_identical_external_ids_*`, `test_isolation.py` | all | graph and retrieval do not hold AI records yet | unassigned |

"Owner: unassigned" is literal: no person has accepted any of these.

## Mandatory cases from the request, and where each stands

| Case | State |
|---|---|
| Two tenants with identical external ids: API, review queue, retrieval checks, memory | tested |
| The same for graph, retrieval, background jobs, caches, exports | not applicable yet: AI records are in none of them |
| Nested grants, cycles, expiry boundary, immediate revocation | tested |
| Concurrent review changes | version conflict tested; two reviewers racing not tested |
| Changed manifest, changed destination, stale policy, reused approval cannot trigger a local action | tested |
| Missing or wrong signer | tested for collector batches: no headers, another key, changed body, changed time, stale time, another tenant, revoked key, repeated body. A decision request still comes from a platform user, unsigned |
| Classifier misses the marker, data policy still denies | tested (flag present or absent, same decision) |
| Harmless similar text does not become an incident | tested (`test_the_decision_does_not_depend_on_the_content_flag`) |
| Citation and cached-answer cases | revocation between retrieval and rendering tested; no answer cache exists; an authorized but unrelated citation is not yet rejected structurally |
| Duplicate event, conflicting id | tested |
| Reordered traces, failed outbox consumer retry | reorder: timeline sorts by time, not tested with a decision; AI import uses no outbox |
| Canary values in ingestion and audit | tested for event import and quarantine; not for model calls |
| Database outage fails closed | tested (503 `UNAVAILABLE`) |
| Disconnected sensor is explicit | tested (coverage state, run gaps) |
| Simulation approval cannot reach an execution state | existing T11/T14 tests; the new action is R2 simulation-only |
| Local demo tools cannot reach the network | source check in a test; no sandbox |
| Existing flows pass with the feature disabled | the whole previous suite runs in `OBSERVE` |

## Pilot targets

| Target | State |
|---|---|
| All deterministic prohibited fixture cases denied | met on fixtures (39-row table, 9-case scenario) |
| Zero isolation failures | met in the tests that exist |
| Audit linkage for local actions, no duplicate effects | met: unique effect per request, audit entry per decision |
| Precision at least 90%, recall at least 85% | **unverified**: no labelled set exists |
| p95 authorization under 100 ms | measured once: p95 20 ms, single in-process client, SHADOW, tiny tenant (see the guide). **Unverified** under concurrency or real volume |
| p95 ingestion to alert under 10 s | **unverified**: not measured |

## Open decisions (no approval is assumed)

- D-13 is built for collectors. Still open: a machine credential for agent runtimes that call `POST /ai/decisions`; whether a tenant may refuse unsigned batches; key expiry and rotation; the five-minute clock window (my default).
- Review expiry (four hours), decision validity (five minutes), heartbeat threshold (15 minutes): defaults I chose.
- Whether a denial should raise an alert for reasons other than the two mapped today.
- Retention for the `ai_` tables: none is set, and the retention job does not touch them.
- D-9, D-11, D-12 and graph weights: untouched, as instructed.

## Next precise task

Continue at the first unmet criterion, in this order. Verify the working tree first; do not re-create anything above.

1. Done: structured claim check for the assistant (`packages/agents/retrieval.py::check_facts`, `conflicts_of`;
   output schema `agent-result-1.1`). ML-BOM reading (`mlbom.py`) and document access history (migration 0027) done; SPDX 3.0.1 AI profile read (`spdx_ai.py`, progress 39), not validated against the schema.
2. M5 done for declared records: graph projection 3.4 and ontology module `ai` (mapping 1.3); snapshots, as-of
   view, comparison and what-if (`packages/aigov/whatif.py`, migration 0025). Grant history done (migration 0026, `ai_delegation_revisions`;
   agents, tools and identities are still updated in place). Open in M5: observed-use edges, model/document/memory nodes, seeded probabilistic trials (need supplied
   assumptions), stale-index scenario (no index record exists).
3. M6 done for the registry, references, profiles and contracts (`specialists.py`, `frameworks.py`, `sectors.py`,
   `integrations.py`, tests `test_ai_specialists.py`, `test_ai_frameworks.py`, `test_ai_sectors.py`,
   `test_ai_integrations.py`). Console reorganised into twelve views with a command center (`overview.py`). Sector exercises: all sixteen run by tests (progress 37). Three thin views filled in (progress 41); cloud identifiers from operator-supplied listings (migration 0028, progress 42) and person-declared links from them to agents (migration 0029, progress 43). Open in M6: the thin views named in the guide's "Console views" table. CSF 2.0 functions and categories and ATLAS 5.6.0 tactics are loaded (catalog `ai-frameworks-2026.12.2`); ATLAS 5.6.0 techniques are loaded as identifiers and names (catalog `ai-frameworks-2026.12.3`, progress 40).
4. M7 done as far as it can be here: all 29 migrations applied to an empty database on 2026-12-20 (version 0029, 71 tables, 61
   with forced row-level security, the same ten without it as at 0025; every migration taken down one step at a time to base and applied again on 2026-12-21, the schema then identical to a fresh one); `scripts/ai_perf.py` measured (see the guide: the 100 ms p95 target is met except with 8 threads in one process); subcapability table reviewed, every row fixture-only
   or planned. The slow concurrent result was the single Python process: with 8 worker processes p95 is 41 to 61 ms; the
   per-tenant audit lock costs a few ms. `make demo-test` and `make perf` re-run on 2026-12-20 (progress 35): both pass after the container was given the gateway mode for its test stack.