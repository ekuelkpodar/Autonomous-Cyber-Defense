# AI defense expansion: test results

Actual results, newest first. Synthetic records only; passing these establishes nothing about production readiness.

| Date | Commit | `make test` | `make test-security` | `make test-e2e` | Notes |
|---|---|---|---|---|---|
| 2026-12-29 | Permission sweep: every route handler starts with a permission check (8 named exceptions); 247 write requests by roles without the permission with a body built from the route's schema, 221 refused by the check and 26 by the body check before it, no row changed in any tenant table but the audit log | 572 passed, 0 failed | 132 passed (440 deselected) | passed | `tests/test_permission_sweep.py` |
| 2026-12-29 | Generated test of requests during a delegation suspension; guard test for decision groupings | 570 passed, 0 failed | 130 passed (440 deselected) | passed | 50 drawn requests plus three fixed examples |
| 2026-12-29 | Decision time indexes (migration 0049), first decisions by index | 568 passed, 0 failed | 130 passed (438 deselected) | passed | measured with 1,000,000 decisions in the scratch database |
| 2026-12-29 | Table constraint: the verifier of a containment did not apply it (migration 0048) | 568 passed, 0 failed | 130 passed (438 deselected) | passed | extended `tests/test_ai_containment.py` |
| 2026-12-29 | Generated test of requests during an applied pause | targeted run | targeted run | passed | 60 drawn requests plus four fixed examples, against a second tenant without the pause |
| 2026-12-29 | Inventory looked up by name in rule evaluation and the component view; baselines say when cut | 567 passed, 0 failed | 130 passed (437 deselected) | passed | guard test and extended `tests/test_ai_baselines.py`; measured on the 10,000-agent tenant (95 wrong "insufficient evidence" entries gone) |
| 2026-12-29 | Isolation sweep of routes that name a record | targeted run | targeted run | passed | 23 routes, 1,538 requests by a second tenant with 39 ids of the first: each answered 403 or 404, and the first tenant's AI rows were unchanged |
| 2026-12-29 | Bounded `/ai/vendors` and `/ai/baselines` | 565 passed, 0 failed | 129 passed (436 deselected) | passed | extended `tests/test_ai_data.py`, `tests/test_ai_baselines.py`; measured on the 10,000-agent tenant |
| 2026-12-29 | Generated test of decisions; two fixes (review per repeat, budget on a repeat) | 564 passed in the full run, then the budget test added and run with its file (565 collected) | 129 passed (435 deselected) | passed | 80 drawn requests plus three fixed examples; 2 new example tests in `tests/test_ai_governance.py` |
| 2026-12-29 | Generated test of event intake | targeted run | targeted run | passed | 40 drawn sequences; in one run 86% had a conflict, 36% a repeat, 55% an unreadable event, 62% several batches |
| 2026-12-29 | Isolation sweep of every AI read | targeted run | targeted run | passed | `tests/test_ai_isolation_sweep.py`: 39 reads asked by a second tenant, none shows an id, slug or marker of the first |
| 2026-12-29 | Category statements (owner, residual risk, not applicable) | 561 passed, 0 failed | 128 passed (433 deselected) | passed | 1 new test in `tests/test_ai_mappings.py` |
| 2026-12-29 | T2.1 part (component kinds), guard test on event reads | 560 passed, 0 failed | 128 passed (432 deselected) | passed | 1 new test in `tests/test_ai_data.py`, 1 in `tests/test_ai_governance.py` |
| 2026-12-29 | T9.2 part (read sweep at scale, migration 0044) | 558 passed, 0 failed | 128 passed (430 deselected) | passed | no new test; the rule, baseline and vendor tests pass unchanged; measured numbers in `docs/performance.md` |
| 2026-12-29 | T7.1 part (five specialists, containment readiness) | 558 passed, 0 failed | 128 passed (430 deselected) | passed | 1 new test in `tests/test_ai_specialists.py`; the run-all test covers 17 handlers |
| 2026-12-29 | T1.6 (category mappings), T9.2 part (scale run, bounded collector coverage) | 557 passed, 0 failed | 128 passed (429 deselected) | passed | 3 new tests in `tests/test_ai_mappings.py`, 1 in `tests/test_ai_governance.py`; measured numbers in `docs/performance.md` |
| 2026-12-29 | T3.1 part (rate per delegation) | 553 passed, 0 failed | 128 passed (425 deselected) | passed | 2 new tests in `tests/test_ai_governance.py`, one with six concurrent requests |
| 2026-12-29 | T6.4, T9.1 part (autonomy table, property tests) | 551 passed, 0 failed | 127 passed (424 deselected) | passed | 8 new tests in `tests/test_ai_autonomy.py`, five with generated inputs |
| 2026-12-29 | T6.3 part 1 (suspend a delegation) | 544 passed, 0 failed | 120 passed (424 deselected) | passed | 1 new test in `tests/test_ai_containment.py`; browser run proposes and withdraws a suspension |
| 2026-12-29 | T6.2 (response stage, close guard) | 543 passed, 0 failed | 119 passed (424 deselected) | passed | 2 new tests in `tests/test_ai_containment.py`; browser run shows the stage on the incident and a refused close |
| 2026-12-29 | T1.4 (ATLAS versions) | 541 passed, 0 failed | 117 passed (424 deselected) | passed | 3 new tests in `tests/test_ai_framework_versions.py`; reader checked once by hand against the publisher's file (digest equal to the recorded one, records equal to the bundled list) |
| 2026-12-29 | T1.0 to T1.3 (slice walk, registry, coverage) | 538 passed, 0 failed | 117 passed (421 deselected) | passed | 4 new tests: `tests/test_ai_domains.py` (3), `tests/test_ai_defense_slice.py` (1) |
| 2026-12-29 | T6.1 (local pause) | 534 passed, 0 failed, 0 skipped | 117 passed (417 deselected) | passed | 4 new tests in `tests/test_ai_containment.py`; browser run walks propose, authorize, apply, release, verify with two people |
| 2026-12-29 | `54d79d5` (baseline) | 530 passed | 113 passed | passed | before any change under the directive |
