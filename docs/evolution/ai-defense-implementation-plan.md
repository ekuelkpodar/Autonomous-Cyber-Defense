# AI defense expansion: implementation plan

Tasks in dependency order. Status words are the directive's (section 36). "FIXTURE_TESTED" means automated tests on
synthetic records pass; nothing below is VALIDATED or OPERATIONALLY_APPROVED. Existing capabilities are listed in
`ai-defense-baseline.md` and are not repeated as tasks.

| ID | Phase | Task | Depends on | Status | Tests | Acceptance | Next action |
|---|---|---|---|---|---|---|---|
| T0.1 | 0 | Baseline record | | IMPLEMENTED | n/a | Baseline document with commit, checks, state by section | none |
| T0.2 | 0 | Tracking documents | | IMPLEMENTED | n/a | Plan, progress, decisions, test results, backlog exist and are current | keep current |
| T6.1 | 6 | Local pause of an agent: propose, authorize, apply, release, verify | existing decisions, alerts, what-if | INTEGRATION_TESTED | `tests/test_ai_containment.py`, browser run | Steps 15 to 21 of the first slice; lease ends by itself; budgets; isolation; audit chain intact | incident link in the console |
| T1.0 | 1 | First vertical slice as one automated walk (24 steps, section 39) | T6.1 | INTEGRATION_TESTED | `tests/test_ai_defense_slice.py` | One test walks all 24 steps through the API; demonstration instructions in `docs/ai-defense/README.md` | none |
| T1.1 | 1 | Domain registry: 20 domains, 80 categories with maturity per dimension derived from controls | | FIXTURE_TESTED | `tests/test_ai_domains.py` | No category claims a capability without a named test file or rule; ceiling FIXTURE_TESTED | owner, residual risk, review date per tenant are not recorded |
| T1.2 | 1 | Coverage read: states per dimension, denominators, filters by domain and state, tenant records received | T1.1 | INTEGRATION_TESTED | `tests/test_ai_domains.py` | No single percentage; every dimension sums to 80 | stored promotions with evidence per tenant; queries by asset, service, time are not built |
| T1.3 | 1 | Coverage view in the console | T1.2 | INTEGRATION_TESTED | browser run | Shows denominators, controls, evidence, limits | ATLAS matrix overlay (needs T1.4) |
| T1.4 | 1 | ATLAS as a versioned import: stored versions, history, comparison, quarantine, going back; mitigations | | INTEGRATION_TESTED | `tests/test_ai_framework_versions.py` | Import of an operator-supplied file; digests; diff of two versions; a quarantined file cannot be put in use | STIX format and the newer ATLAS data layout are not read; no second-person step for putting a version in use |
| T1.5 | 1 | D3FEND tactics and techniques as a versioned import | T1.4 | NOT_STARTED | | Seven tactics browsable; mapping provenance kept | |
| T1.6 | 1 | Mapping registry with provenance: a tenant states a category-to-framework mapping, another person reviews it | T1.1, T1.4 | INTEGRATION_TESTED | `tests/test_ai_mappings.py` | No mapping shipped; proposer cannot review; a record missing from the list in use is flagged and cannot be accepted | ATT&CK and D3FEND records cannot be named |
| T2.1 | 2 | Inventory kinds not yet held: datasets, pipelines, inference endpoints, business-service link for agents | | NOT_STARTED | | | |
| T3.1 | 3 | Budgets beyond call counts: an optional rate per delegation (done); token, cost and time limits (not built) | | PARTIALLY_IMPLEMENTED | `tests/test_ai_governance.py` | Deny when exceeded; exact under concurrent requests | token, cost, time, concurrency: no source of such records |
| T3.2 | 3 | Detectors for stale inventory, missing telemetry, unverified components as alerting rules | owner decision per rule | BLOCKED | | | owner decision (rules move from shadow only by decision) |
| T4.1 | 4 | AI layers as a temporal multilayer snapshot; measures on them | | NOT_STARTED | | Exact, bounded, declared; not a score | |
| T4.2 | 4 | Spectral and symmetry measures on bounded graphs with synthetic benchmarks | T4.1 | NOT_STARTED | | | |
| T5.1 | 5 | AI risk dimensions kept separate, versioned | T1.2 | NOT_STARTED | | No single added score; missing inputs stated | |
| T5.2 | 5 | What-if scenarios beyond the five existing kinds | | NOT_STARTED | | | |
| T6.2 | 6 | Response stage of an incident derived from its containments; coded disposition; close guard | T6.1 | INTEGRATION_TESTED | `tests/test_ai_containment.py`, browser run | Closing refused over an unfinished containment; no auto-close; stage shown on the incident | the wider state list (triaged, reopen) for incidents in general |
| T6.3 | 6 | Further local actions: suspend delegation (done); quarantine document, quarantine memory proposal (not built) | T6.1 | PARTIALLY_IMPLEMENTED | `tests/test_ai_containment.py`, browser run | Each with handler, lease or reversal, verification, test | document and memory quarantine; the other named actions |
| T6.4 | 6 | Autonomy table A0 to A6, asked by containment at proposal and at apply | T6.1 | INTEGRATION_TESTED | `tests/test_ai_autonomy.py` | Weaker evidence, a less enforcing mode or a protected asset never allows more (property tests); A5 and A6 do not exist | evidence kinds other than a policy denial have no proposal path |
| T7.1 | 7 | Specialists wired to the new functions: risk coverage review, containment readiness, response status, framework versions, cloud evidence | T1.1, T6.1, T6.2 | PARTIALLY_IMPLEMENTED | `tests/test_ai_specialists.py` | 17 of 20 run a tested handler; each writes one audit entry and nothing else | most of the forty named roles have no entry |
| T8.1 | 8 | AEGIS-T2A contracts (ActionProposal and the seven others), mock adapter, contract tests | access to the repository for verification | BLOCKED (verification) | | Mock adapter can be built; interoperability stays unverified | build mock against the existing 0.2 export |
| T9.1 | 9 | Property-based tests for the invariants | T6.1, T6.4 | PARTIALLY_IMPLEMENTED | `tests/test_ai_autonomy.py` | Autonomy monotonic; decision: contained never allowed, prohibited never allowed, an allow rests on a grant in force | properties for tenant isolation, audit and idempotency are example tests, not generated |
| T9.2 | 9 | Measured numbers at 10,000 agents and 1,000,000 events | | PARTIALLY_IMPLEMENTED | `scripts/ai_scale_perf.py`, `docs/performance.md` | One client, one machine; the overview read was found to grow with events and was bounded | several clients, the graph projection and rule evaluation at this size were not measured |
| T9.3 | 9 | `docs/ai-defense/*` for each capability as it lands | | IN_PROGRESS | | A document exists only for something that works | |
