# Progress log

Newest first. Each entry says what was done, what was verified and what the next session should do.

## Continuation record (state after the twenty-second entry)

Verified on the last commit (2026-12-18): lint clean, 319 tests passed (42 security), ontology validation and the browser test passed. 23 capabilities fixture-only, 77 planned.

Everything left in M3.2 and the performance list now needs an owner view. Next, in order:

1. **D-11** (batched alert writes in finding detection) and **D-12** (parallel graph writes): implement
   whichever the owner accepts; both have their measurements in `docs/performance.md`.
2. M3.2 remainder, each needing a decision first: a comparison of two snapshots (no snapshot is stored
   today, only its digest with a simulation run, so what to keep and for how long must be decided);
   weighted measures (what a weight means: confidence, criticality or neither).
3. M3.3 (identity and reachability layers): identities are in PostgreSQL and could join the snapshot as
   a second layer without a decision; network reachability has no source data yet.
4. `GET /graph/nodes?label=Asset` still sorts every asset node by name (117 ms at 120,000). Left as
   it is: no index-backed order was tried.
5. M2 detection waits on D-10, M1.4 on D-9. Ranking: exhaustive sets of three only if asked for.

Waiting on the owner: D-1 to D-8 as before; **D-9**, **D-10**, **D-11**, **D-12**, all in
`implementation-roadmap.md`.

## 2026-12-18 (twenty-second entry): betweenness and cut points with no declared fallback

**Done**

- Measure "betweenness with no declared fallback" (Brandes on the relationships not declared
  redundant; same 2,000-node limit, reported as not computed above it).
- Structure section `without_fallback`: groups, cut points and bridges with redundant relationships
  left out; each cut point says whether it is also one of the whole network. Shown on the Dependency
  network page. Analysis version 1.2.

**Verified (actual results)**

- `make lint` passed. `make test`: 319 passed (1 new). `make test-security`: 42 passed.
  `make ontology-validate` and `make test-e2e` passed.
- Known answers by hand: a square with one declared fallback (betweenness 1/12 and 1/12 with it, 1/6
  and 0 without; no cut point with it, two without), and a line split by its redundant edge.

**Not done**

- Not timed on a large network: the new measure costs one more betweenness run (4.5 s at 5,000 nodes
  when last timed, refused above 2,000).

## 2026-12-18 (twenty-first entry): anchor check bounded

**Done**

- `GET /audit/anchors` no longer reads every entry into the API process: the database returns only the
  anchored entries with their position, and the chain part is bounded by the 50,000-entry window.
  Longer log and nothing wrong: `ok: null`, shown in the console as not a pass by itself.
- An anchor line whose sequence is not a number is now reported as a problem instead of raising.

**Verified (actual results)**

- `make lint` passed. `make test`: 318 passed (1 new). `make test-security`: 42 passed.
  `make ontology-validate` and `make test-e2e` passed.
- 200,000 synthetic entries with 20 anchors, two runs each: 0.88 and 0.93 s bounded, 2.91 and 2.99 s
  for the whole chain.

## 2026-12-18 (twentieth entry): audit check bounded, snapshot digest covers redundancy, first M3.2 measure

**Done**

- Audit endpoints timed at 120,000 assets (the baseline script now creates an auditor): list 10.8 ms,
  verify 96.7 ms for 6,201 entries. Filled to 200,000 entries the whole check took 2.92 s, so one
  request now checks at most 50,000 entries (0.71 s), reads in batches, and answers `ok: null` with
  `next_after_seq` until the log has been checked to the end. The console follows the continuation.
- Defect found and fixed: the snapshot digest did not cover the redundancy flag, although the outage
  simulation reads it. A dependency marked redundant after a run left `network_unchanged: true`.
  Snapshot version 1.1 covers the flag; a run recorded with 1.0 is still checked with the 1.0 digest
  and says its check does not cover the flag; comparing runs of different versions gives
  `same_network: null`.
- M3.2 first slice: the measure "dependents with no declared fallback" (transitive dependents along
  chains with no dependency declared redundant), with its declaration naming the attribute it reads.
  Analysis version 1.1.

**Verified (actual results)**

- `make lint` passed. `make test`: 317 passed (2 new). `make test-security`: 42 passed.
  `make ontology-validate` and `make test-e2e` passed.
- Known answers by hand for the new measure: a diamond with one redundant edge, both edges redundant,
  and a cycle opened by a redundant edge.

**Not done**

- `GET /audit/anchors` is not bounded and was not timed on a long log.
- Stored runs recorded before snapshot 1.1 cannot be told apart from the network now by a changed
  redundancy flag; the reply says so instead of guessing.

## 2026-12-17 (nineteenth entry): remaining lists timed, node search by label, two experiments recorded

**Done** (figures in `docs/performance.md`, The remaining lists, node search, and two experiments not adopted)

- Timed every list and summary endpoint at 120,000 assets: all but three answer in under 20 ms.
- Node search with a label uses a template that names the label, so the index is used: the console's
  service list 239 ms to 19 ms, its asset start-node list 318 ms to 117 ms.
- Measured and not adopted: four parallel graph write sessions (66.9 s to 45.5 s, with lock waits;
  decision D-12) and a stored lower-case search column (about 50 ms off an answer).
- Recorded D-11: whether finding detection may write alerts in batches.

## 2026-12-17 (eighteenth entry): list pages cut before joining; projection, word match and import variation measured

**Done** (figures in `docs/performance.md`, List pages, projection settings, the asset word match and import variation)

- `GET /findings`, `GET /alerts` and `GET /risk/assessments` joined the tenant's whole inventory before
  taking a page. They now take the page first: about 100 ms became about 20 ms at 120,000 assets. This
  explains the slower findings list reported in the last two entries.
- Measured and left alone, with the reason recorded: projection transaction size and Neo4j heap (no
  effect), the asset word match (a faster variant removed the bound), `GET /events?q=` (the intended plan).
- Import time varies with PostgreSQL's checkpoints and autovacuum, not with the import code.

## 2026-12-17 (seventeenth entry): Start here page, grouped navigation, README with screenshots

- Console: a Start here page (purpose, five steps with links, a legend of labels, what the console will
  not do) and navigation grouped as Monitor, Investigate, Decide, Assure, Data, Platform. Overview stays
  the default page. The browser test covers the new page.
- README rewritten at the top with five screenshots of the seeded synthetic demo tenant (`docs/images/`).
- A test asserted that the bundled NVD snapshot is fresh; eleven days after its retrieval date it is
  correctly stale, so the test now follows the snapshot's age.
- Verified: lint clean, 313 tests passed (42 security), browser test passed. The "next, in order" list
  above is unchanged.

## 2026-12-09 (sixteenth entry): second 120,000-asset run, one projection after an import, answer sources

**Done** (figures in `docs/performance.md`, Second 120,000-asset run, and where the worker's time goes)

- Ran the 120,000-asset baseline a second time. Risk assessments and answers returned to their earlier
  level (noise); findings and event search stayed slower in both later runs (not explained). Import time
  varies between 43 and 83 s on the same code, which the previous entry did not say.
- Timed each queued message after an import. A second whole-tenant projection (35 s) is gone: projection
  messages are handled last in a batch and a whole-tenant run closes the projection messages still
  waiting. 137 s became 114 s (one run each).
- The alert and finding sources of an answer look up each record's asset instead of joining every asset.

**Not changed, on purpose**: finding detection writes one alert and one audit entry at a time (25 to 31 s
for 6,062 alerts).

**Not done**: sets of three in the ranking (only if asked for).

## 2026-12-09 (fifteenth entry): batched inventory import, reconcile hashed as read, 120,000 assets re-measured

**Done** (figures in `docs/performance.md`, Batched import, re-measured at 120,000 assets)

- Inventory import validates each section, then writes its rows in batches of 1,000 with the same
  statements and resolves ids with one query per batch. Per-row quarantine reasons are unchanged; a test
  compares batch sizes 2 and 1,000. 205.5 s became 50.9 s at 120,000 assets (one run each).
- Reconcile reduces each source row to its hash as it is read: peak memory 1.3 GB to 379 MB at 120,000
  assets, time 34 s to 30.7 s.
- Overview asset figures: decided to keep the single pass and state its cost rather than add a trigger to
  every asset write.

**Not established**: most read latencies were higher in the one new run; nothing in those paths changed.

**Not done**: sets of three in the ranking (only if asked for).

## 2026-12-09 (fourteenth entry): profiled import, scoped finding detection, lighter reconcile and overview

**Done** (figures in `docs/performance.md`, After profiling the slow steps)

- Inventory import: ids found or created during an import are remembered for that import; 86 to 89 s became
  44 to 48 s at 40,000 assets.
- Finding detection after an inventory or SBOM import is queued for the touched assets only (it was a
  whole-tenant message, against this repository's own working note); a test shows nothing is missed.
- Reconcile keeps one hash per node and edge of the source side; peak memory 548 MB to 340 MB at 40,000 assets.
- Overview reads its three asset figures in one pass.

**Checked and found to be noise**: one run showed the worker after a one-asset change at 4.4 s; a rerun and a
profile showed 1.3 s, all of it finding detection, which led to the scoping above.

**Not done**: sets of three in the ranking (only if asked for).

## 2026-12-09 (thirteenth entry): 120,000-asset run, bounded list search, paged graph reads, budget in ranking

**Done**

- Measured a 120,000-asset tenant once (`docs/performance.md`, Above 100,000 assets): the batched projection
  held (265,569 nodes), nothing dead-lettered.
- `GET /assets?q=` and `GET /events?q=` read at most 50,000 rows a request; the response carries
  `search.complete` and, when the window ended first, a cursor that continues from there. The console says
  "No match among the records searched so far" and offers "Search older records".
- The projection and reconcile read the graph in pages of 5,000 nodes; results are identical (tested in
  consistent and drifted states).
- Ranking 1.3: a budget in the requester's cost unit; singles and pairs that fit are ranked together, those
  that do not are counted, the greedy sequence stops when nothing fits.

**Found, not fixed**: reconcile memory and time at 120,000 assets; `/overview` growing with the tenant.

## 2026-12-09 (twelfth entry): batched graph projection, cost and per-asset effectiveness, long sensor files, bounded word match

**Done**

- Graph projection: a difference above 5,000 rows is written in transactions of 2,000, additions before
  removals; a tenant's graph is cleared in steps. ADR 0002 amended (large writes are no longer atomic).
  The 40,000-asset tenant that dead-lettered before now projects completely and reconciles exactly.
- Outage model 1.3 and ranking 1.2: effectiveness per asset; a cost per asset that only the requester
  states (their unit, stored with the run only), reduction per unit of cost, ordering by it (refused when a
  candidate has no cost), greedy by gain per cost.
- Console: a sensor file over 5,000 lines is sent in parts of 5,000 (up to 100,000 lines) and added up;
  line numbers stay those of the file; a failed part says what was imported before it.
- Answers: the word match of assets, alerts and findings reads the newest 100,000 of each; an older asset
  is found by exact identifier, its alerts and findings through it, a finding also through its advisory.

**Measured** (`docs/performance.md`, Beyond 10,000 assets): projection complete at 40,000 assets in two runs;
answers about 100 to 205 ms on the query path.

**Not measured**: anything above 40,000 assets.

## 2026-12-09 (eleventh entry): pairs and partial protection, plans citing runs, more answer sources, 40,000-asset run

**Done**

- Outage model 1.2: protection that works in part (one assumed number; same draw, so runs stay paired).
- Ranking 1.1: exhaustive over pairs as well as single assets, with the distance from the sum of the single
  effects; an optional greedy sequence labelled as not proven best (a test shows it missing the best pair).
- Migration 0021: a plan's author can cite recorded what-if runs. The citation is inside the approval
  digest (only when present, so earlier digests hold), the policy decision does not read it, and a run of
  another tenant makes the plan invalid.
- Answers read a loaded advisory named exactly in the question and the declared dependents of a named asset.
- 40,000-asset run: answers took about 2.2 s because every event was scanned; under RLS the full-text
  index cannot be used. Bounded to the newest 20,000 events plus an indexed lookup by named asset: 135 to
  230 ms.

**Found, not fixed**: the whole-tenant graph projection fails on Neo4j transaction memory at 40,000 assets.

**Not built, needs a decision**: splitting background validation (D-9); a rule that interprets network
events (D-10).

## 2026-12-08 (tenth entry): relay rule, sensor import page, more answer sources, timings, protection ranking

**Done**

- Rule `sensor-high-severity` 1: one alert per asset, sensor rule and clock hour for a Suricata or Wazuh
  record banded high or critical. Unmapped to a technique on purpose.
- Imports page: sensor-file card (format, asset map, file) showing stored, skipped and rejected lines.
- Answers also read controls, obligations and evidence. A control's or obligation's status is not restated.
- Timed on a 10,000-asset tenant (`docs/performance.md`): answers 80 to 510 ms, so no text index was added;
  background validation 539 s. Fixed: a validation job recorded the start of the worker's transaction as its
  finish time.
- `packages/simulation/options.py` and `POST /simulations/protection-options`: single assets ranked by paired
  reruns, with an interval and a "distinguishable from the next" flag; console button and table.
- Correction: the previous record called item 4 "M5". M5 is regulatory work (blocked on D-1); the ranking
  belongs to M4 and M7.

**Not done**: combinations and cost in the ranking; rules that interpret network events; a split
validation job; retrieval beyond 10,000 assets.

## 2026-12-08 (ninth entry): M6.1 answers with checked citations

**Done**: `packages/agents/retrieval.py` (`lexical-1`: word matching over assets, alerts, findings,
incidents and events on the tenant connection; lexical citation check; explicit abstention), task type
`grounded_answer` in the gateway and mock provider, `POST /assistant/answers`, console page *Ask your
records*, `docs/retrieval.md`. Mock provider only; question and answer are not stored.

**Not done**: no real model (decision D-7); no documents, graph paths or reference data as sources; no
answer-quality measurement; text matching is unindexed and untimed at scale.

## 2026-12-08 (eighth entry): M2.1 offline telemetry parsers

**Done**: `packages/connectors/telemetry.py` (`telemetry-parsers-1.0`: Suricata EVE alerts, Zeek notice.log
JSON, Wazuh alerts.json), `POST /imports/telemetry`, `GET /imports/telemetry/formats`,
`scripts/telemetry_import.py`, synthetic files in `fixtures/synthetic/telemetry/`,
`docs/integrations/telemetry-parsers.md`. Field names were checked against each tool's documentation
before writing; what could not be confirmed is listed in that document. Capabilities 016 and 021 moved
to fixture-only.

**Not done**: no real export has been parsed; no console page for the import; no rule reads network or
file events; Zeek TSV, Sysmon, Windows and cloud logs are not parsed.

## 2026-12-08 (seventh entry): M4.2 protection assumption and run comparison

**Done**: outage model 1.1 (`protected` assets never fail; they still consume their draw so that runs
with one seed stay aligned), `packages/simulation/compare.py`, `GET /simulations/compare`, form field and
comparison on the risk page. A comparison states whether the runs were paired, unpaired or on
different networks before showing numbers.

**Not done**: partly effective mitigations, more than two runs, correlated failures.

## 2026-12-08 (sixth entry): M1.4 background validation

**Done**: migration 0020 (`semantic_validations`, RLS, one waiting job per tenant, a constraint that only
a completed job holds a verdict), `packages/semantic/jobs.py`, worker topic `semantic.validate`, API
`POST/GET /semantic/validations`, a section on the Ontology explorer page.

**Not done**: no timing on a large tenant; the verdict is not refreshed when records change; the job
runs inside one worker transaction and holds the graph in memory.

## 2026-12-08 (fifth entry): M1.3 finished for identities, alerts, incidents and techniques

**Done**

- Two new modules, `identity` and `detection` (1.0.0), and mapping `semantic-mapping-1.2`: identities with
  documented entitlements (declared), alerts (inferred), incidents and their alerts (declared), and
  the technique a rule's author says the rule resembles (inferred, always through a qualifying
  assertion that names the rule and version).
- Totals: 8 modules, 26 classes, 97 properties, 35 concepts, 23 node shapes, 32 invalid cases, 16
  competency questions (`make ontology-validate`: 50 checks). 12 record kinds, 10 relationships.
- Mapping queries can now carry constant parameters (`EntityMap.params`), used for the rule-to-technique
  pairs that live in code.

**Not done**: events (left out on purpose), countermeasures and control-to-countermeasure links,
plans, risk and simulation records.

## 2026-12-08 (fourth entry): M1.3 started, obligations in the ontology

**Done**

- Control module 1.1.0: `ctl:Obligation`, obligation kinds, applicability, `ctl:requires` and a derived
  `ctl:obligationStatusAtExport`. Three new shapes: required fields, status follows the applicability
  decision, and pass needs at least one required control with every required control passing.
- Mapping `semantic-mapping-1.1`: obligations and reviewed obligation-to-control mappings. Draft
  mappings are not exported. The status is derived at export by the same rules as the API.
- Totals now: 21 classes, 75 properties, 32 concepts, 16 node shapes, 22 invalid cases, 12
  competency questions (`make ontology-validate`: 36 checks).

**Verified**: see the test numbers in IMPLEMENTATION_STATUS.md for this commit.

**Still open in M1.3**: identities and access, alerts, incidents, events, techniques.

## 2026-12-08 (later still): M4.1 recorded simulation runs

**Done**

- `packages/simulation/outage.py`: a seeded random-outage what-if over the dependency snapshot, with
  down and degraded states, a Wilson interval per service and the distribution of services down.
- API `POST /simulations/outage`, `GET /simulations`, `GET /simulations/{id}`; runs are stored in the
  existing `risk_scenarios` table (no migration) with seed, model version, assumptions and snapshot
  digest, and audited. Reading a run reports whether the network has changed since.
- Console: form, result and recorded runs on "Risk and simulation". `docs/science/simulation.md`.

**Verified (actual results)**

- `make lint` passed. `make test`: 251 passed (5 new). `make test-security`: 39 passed.
  `make test-e2e` passed with the new step.
- Same seed and snapshot give an identical result; with two assets at 0.2 the estimate's interval
  contains the exact 0.36 for both seeds tried; limits refuse.

**Next session, in order**

1. M1.3 map the remaining graph entities into the ontology.
2. M1.4 validation as a durable job.
3. M4.2 compare runs and mitigation options.
4. M2.1 offline telemetry parsers; M6.1 retrieval with checked citations (mock provider).

## 2026-12-08 (later): M3.1 network-science core

**Done**

- `packages/network_science`: a tenant-scoped dependency snapshot read from PostgreSQL (services, the
  assets that support them, "relies on" edges, a structure digest) and five declared measures plus
  whole-network structure (components, cycles, cut points, bridges, longest chain).
- API `GET /network/measures`, `GET /network/analysis`; console page "Dependency network".
- NetworkX 3.7 added (BSD-3-Clause, passes the licence gate). PageRank is a small plain-Python power
  iteration so that SciPy and NumPy are not pulled in.
- `docs/science/network-science.md`.

**Verified (actual results)**

- `make lint` passed. `make test`: 246 passed (9 new). `make test-security`: 38 passed.
  `make test-e2e` passed with the new step. `make licenses`: 182 packages, none denied.
- Known answers worked out by hand: path, star (PageRank against its closed form), ring, separate
  components, a cycle inside a chain, a self-reference.
- Timing, one run: 5,000 nodes and 9,480 edges, betweenness 4.5 s, everything else under 0.2 s.

**Not done**

- Redundancy-aware, weighted, temporal and multilayer measures; cascade or percolation models;
  stored results and comparison between snapshots.

**Next session, in order**

1. M1.3 map the remaining graph entities into the ontology.
2. M1.4 validation as a durable job.
3. M4.1 recorded simulation runs (use `Snapshot.sha256()` as the graph snapshot identifier).
4. M2.1 offline telemetry parsers; M6.1 retrieval with checked citations (mock provider).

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

## Twenty-third entry (2026-12-20): AI agent governance, first slice

Request: the "Autonomous Cyber Defense 2.0" implementation prompt. Full record, traceability table and the
ordered list of what is left: [ai-governance-checkpoint.md](ai-governance-checkpoint.md).

**Done**

- Migration 0022 (ten tenant tables, RLS forced), `packages/aigov` (pure decision function, service, strict
  contracts, freight scenario, rules), 19 routes under `/ai`, the AI activity console page, `make demo-ai`.
- One new registered action, `pause_agent_workflow_review` (R2, simulation only); registry 2026.12.2.
- Guide, ADR 0006, threat-model section, README and working notes updated.

**Verified (actual results)**

- Before: `make lint` passed; `make test` 319 passed.
- After: `make lint` passed; `make test` 376 passed, 0 failed, 0 skipped (52 + 5 new); `make test-security`
  91 passed; `make ontology-validate` 50 checks, none failed; `make test-e2e` passed with two new AI steps;
  `make demo-ai` run twice against the test database (second run adds nothing).
- Not run: `make demo-test` (Compose), `make perf`, a migration on a clean database other than the test
  database's upgrade from 0021.

**Not done**

- Milestones M3, M5, M6, M7 and the rest of M4. Nothing is measured: latency, throughput, precision and
  recall are unverified.
- Nothing was published or pushed as part of this request.

**Open decisions**: D-13 and the defaults listed in the checkpoint.

## Twenty-fourth entry (2026-12-20): AI monitoring completed for the inputs that exist

- Migration 0023: append-only destination history, dated by the server. Rule AI-01 (revision 2, rules version
  2026.12.2) now judges an observed destination by the state it had at the event's time.
- `packages/aigov/baselines.py`: each agent's daily counts against its own earlier days; fewer than seven days is
  "not enough history". `packages/aigov/correlate.py`: records related to an AI alert, exact joins apart from
  inferred ones. Both read-only, with console views.
- Verified: `make lint` passed; `make test` 380 passed, 0 failed, 0 skipped; `make test-security` 91 passed;
  `make ontology-validate` no failure; `make test-e2e` passed. Migration 0023 was applied to the test database by
  upgrade from 0022; not run on a clean database.
- Still unverified: precision and recall (no labelled data), latency under concurrency.
- Next: M3 (retrieval permissions, memory, supply chain). See the checkpoint.

## Twenty-fifth entry (2026-12-20): AI data security (M3), without claim verification

- Migration 0024: `ai_documents`, `ai_retrieval_checks` (append-only), `ai_memory_revisions`, `ai_components`.
  Metadata only: no document text, memory text, prompt or model file is stored or opened.
- `packages/aigov/datasec.py`: access checked before retrieval and again before rendering, one uniform refusal
  reason for the caller; memory as proposals reviewed by a second person, expiring, append-only, restorable.
- `packages/aigov/supply.py`: component records with open points derived on read and approvals pinned to a
  version and digest; provider view in four separate lists. Rules AI-07, AI-08, AI-12 evaluated read-only
  (rules version 2026.12.3). The event contract gained an optional `provider_ref`.
- The memory route is `/ai/memory/restore`: an existing test (T11) forbids any route named "rollback", and it
  was kept as it is.
- Verified: `make lint` passed; `make test` 385 passed, 0 failed, 0 skipped; `make test-security` 93 passed;
  `make ontology-validate` no failure (run before the last rename); `make test-e2e` passed.
- Not done in M3: structured claim verification for the assistant, ML-BOM fields in the SBOM parsers, document
  access history (so AI-08 is undecided for events older than a document's last change).
- Next: the claim-verification item, then M5. See the checkpoint.

## 26. Structured claim check for the assistant (2026-12-20)

- Output schema `agent-result-1.1`: a claim carries assertions (record, field, value, digest of the record as sent).
  The gateway sends each record's digest; the mock provider states the fields its sentence was filled from.
- `packages/agents/retrieval.py`: `check_facts` withholds a claim with no assertion, a wrong value, an unknown field,
  another revision, a fact about an uncited record, or a cited record that supports nothing stated. `conflicts_of`
  flags retrieved records of the same item that disagree; nothing is resolved. Version `structured-1`.
- Console: the assistant lists the compared fields and marks conflicting evidence.
- It compares stated fields with stored records; it is not verification of truth. No real model has been connected,
  so how often a real provider's answers pass is unmeasured.

## 27. AI inventory in the graph and the ontology (2026-12-20)

- `projection-3.4`: nodes `AiAgent`, `AiTool`, `AiDestination`, `AiDelegation`; declared edges `RUNS_ON`, `ACTS_AS`,
  `DELEGATES_TO`, `DELEGATED_BY`, `NARROWS`, `PERMITS_TOOL`, `PERMITS_DESTINATION`. Inventory import and revocation
  queue a whole-tenant projection.
- New draft ontology module `ai` 1.0.0 with five shapes, seven invalid cases and CQ-17 to CQ-19;
  `semantic-mapping-1.3` (four entities, seven declared relationships). CQ-08's expected count changed from 9 to 18
  declared assertions because the example gained nine.
- Verified: lint passed; 396 tests passed, none failed or skipped; security 93 passed; ontology check 60 checks, none
  failed; end-to-end passed.
- Not projected: runs, events, decisions, documents, memory, components, model versions, MCP servers, cloud resources.

## 28. AI snapshots, as-of views and what-if (2026-12-20)

- Migration 0025: `ai_snapshots`, `ai_simulations` (append-only, RLS). `packages/aigov/whatif.py`, routes in
  `apps/api/routes/ai_graph.py`, a What-if tab on the AI activity page.
- Five scenarios on declared records, baseline and scenario on the same snapshot; six hand-calculated cases.
- Not modelled and said so: stale retrieval index, provider outage beyond one destination, recovery times,
  reachability, service impact, probabilities. No seeded trials: nobody supplied probabilities, so none are used.

## 29. M6: specialists, framework references, sector profiles, integration contracts (2026-12-20)

- `specialists.py`: 16 entries, 12 wired to tested read-only functions, 4 unavailable with reasons.
- `frameworks.py`: OWASP LLM 2025, OWASP Agentic 2026 and NIST AI RMF function names read from publisher pages on
  2026-12-20; CSF 2.0 and ATLAS not loaded (identifiers could not be read). 15 proposed links, none reviewed.
- `sectors.py`: 16 profiles, 3 exercised by tests, 13 templates. Names from the CISA sector page.
- `integrations.py`: 5 proposed inbound contracts with synthetic fixture documents and an inert proposal export;
  `integrations_enabled` defaults to off.
- Console: tabs "What-if" and "Specialists and references" on the AI activity page.
- Not done: the twelve-view console reorganisation, a command-center page, cancellation of long jobs, any confirmation
  of a contract by a sibling system, review workflow for framework links.

## 30. M7: release review (2026-12-20)

- All migrations applied from empty on a scratch database: version 0025, 65 tables, 55 with forced row-level security.
- `scripts/ai_perf.py` (`make perf-ai`): decisions p95 21 to 26 ms with one client, 198 to 216 ms with 8 concurrent
  clients on one tenant. The proposed 100 ms target is therefore not met under that concurrency. Cause not isolated.
- Subcapability table reviewed: every AI row is fixture-only or planned. The 100-area registry is unchanged
  (23 fixture-only, 2 planned groups as before).
- Not run in this pass: `make demo-test`, `make perf`.

## 31. Concurrency result explained (2026-12-20)

- `scripts/ai_perf.py` now runs four layouts. 8 threads in one process: p95 about 200 ms. 8 processes, one tenant:
  44 to 61 ms. 8 processes, 8 tenants: 41 to 53 ms. The limit was the single process; the per-tenant audit lock
  costs a few milliseconds and was left as it is.

## 32. Grant history (2026-12-20)

- Migration 0026: `ai_delegation_revisions`, append-only, server-dated, one backfilled `recorded` row per existing grant.
- A revision is written only when a grant's limits differ from its last revision (`recorded`, `changed`, `revoked`).
- `GET /ai/delegations/{id}/history`; `GET /ai/dependencies?as_of=` now also returns the grants as recorded then.
- Not covered: agents, tools and identities are still updated in place; a revision says what was recorded, not used.

## 33. ML-BOM reading, document access history, link review (2026-12-20)

- `packages/aigov/mlbom.py` and `POST /ai/supply-chain/ml-bom`: machine-learning components of an operator-supplied
  CycloneDX document become pending components with declared digests. Model-card text is not read. SPDX 3 not read.
- Migration 0027: `ai_document_revisions` (rule history) and `ai_framework_link_reviews`, both append-only.
- `GET /ai/documents/{id}/history`: rule revisions plus the newest 2,000 retrieval checks that named the document.
- `POST /ai/frameworks/links/review` (permission `ai.review`): accepted or rejected per tenant and catalog version;
  `verified_links` stays 0 and `evidence_status` stays `none`.
- Not done: CSF 2.0 and ATLAS identifiers (still not read from the publisher), SPDX 3 AI profile.
- Later the same day: NIST CSF 2.0 (6 functions, 22 categories, from the text of NIST CSWP 29) and MITRE ATLAS 5.6.0
  (16 tactics, from the publisher's data file, which marks itself deprecated) loaded as identifiers and names; catalog
  version `ai-frameworks-2026.12.2`; two new proposed links to CSF, none to ATLAS. Seventeen proposed links in all.

## 34. Console: twelve views (2026-12-20)

- The AI activity page is regrouped into the twelve views of the request, linkable as `#/ai/<view>`; the command
  center is the default and reads `GET /ai/overview` (stored counts with totals, each linking to its list).
- New in the console: grant history, as-of selector with delegations as recorded then, inventory filters, link review.
- Thin by necessity and labelled so: cloud (no cloud inventory), identity (use exists only as counts), threat
  references (no AI threat feed), agent activity (no cost data, no drawn waterfall).
- Not checked: narrow screens and keyboard-only use of the new views.

## 35. Container demo test and performance baseline re-run (2026-12-20)

- `make demo-test` first failed twice: the image build could not verify TLS behind this environment's proxy (the
  runbook's override with the proxy CA fixed that, kept outside the repository), then the browser test's AI step
  timed out because the container ran in `OBSERVE`. `infra/docker-compose.yml` now passes `ACIP_AI_GATEWAY_MODE`
  through (default `OBSERVE`) and `scripts/compose_e2e.sh` sets `LOCAL_ENFORCE` for its own stack. Third run: passed.
  This step had not been run in a container since the AI work began, so it had been failing unnoticed.
- `make perf` on a scratch database at migration 0027: figures in docs/performance.md, no regression one run can show.
- Not repeated: `make load-test`, the restore drill.

## 36. AI views: narrow screens and keyboard (2026-12-20)

- Tab lists take arrow keys, Home and End and are one Tab stop; the focus stays on the tab chosen by key.
- Browser test: all twelve views fit a 390 px page; keyboard-only path through views and a table row.
- Fixed: the selected row in the incident workspace was not highlighted.
- Not checked: screen reader, contrast, touch.

## 37. Sector exercises, load test and restore drill (2026-12-20)

- All sixteen sector profiles now have an exercise that a test runs with synthetic records (`sector-profiles-2026.12.2`,
  18 tests in `tests/test_ai_sectors.py`). The thirteen new ones call existing services only: AI what-if, retrieval
  check, component approval, authorization and review, delegation revocation and expiry, control evidence, plan
  simulation and review. Each has one actor, so none shows a second person's acceptance; none has a route or button.
- `make load-test` repeated: no errors; throughput about a quarter below 7 December. Old and new code measured in turn
  on the same machine and database are equal, so the AI work is not the cause; the cause of the gap was not established.
- Restore drill run by hand on the load-test database failed its graph check until the worker had finished its queued
  projection messages, then passed. The drill now reports queued projection work next to a mismatch
  (`projection_messages_not_done`, `graph_note`); the check itself is unchanged.
- Not done: review of any profile by someone from the sector; screen reader, contrast and touch checks.

## 38. Automated accessibility rules in the browser test (2026-12-20)

- `tests/e2e/flow.mjs` runs axe-core 4.14.1 (dev dependency, MPL-2.0, used unmodified and not shipped in the console)
  with the WCAG 2.0 to 2.2 A and AA rules on the twelve AI views (390 px and 1440 px light, 1440 px dark) and on every
  navigation page (light and dark). Zero violations required.
- Found and fixed: contrast of grey text and outlined status tags (136 reports on the AI views); wide tables not
  reachable by keyboard for scrolling. Colours are variables with light and dark values (`apps/web/src/styles.css`).
- Not done: a screen reader session, a touch device, zoom and text spacing. These need a person.

## 39. SPDX 3.0.1 AI profile reader (2026-12-20)

- `packages/aigov/spdx_ai.py` and `POST /ai/supply-chain/spdx-ai`: AI and dataset packages of an operator-supplied
  JSON-LD document become pending components with declared digests. Allow-listed metadata only; context compared as
  text, nothing fetched, document not stored. Names taken from the publisher's schema and context (read 2026-12-20).
- Not a validator (`validated: None`). Example document synthetic; passed the publisher's schema in a one-off check
  outside the repository. No document from a real SPDX tool was read. No console form for either reader.
- Tests: `tests/test_ai_spdx_ai.py` (4).

## 40. MITRE ATLAS techniques (2026-12-20)

- `fixtures/public/atlas/`: identifiers, names, tactic membership and parent of the 170 techniques and sub-techniques of
  ATLAS 5.6.0, derived from the publisher's data file (Apache-2.0; hashes of source and derived file recorded).
  No descriptions, mitigations or case studies. The source marks itself deprecated.
- Catalog `ai-frameworks-2026.12.3`: six proposed links from AI rules to ATLAS techniques (23 links in all), none
  reviewed. Earlier link reviews are shown as made for the previous catalog version.
- Nothing maps an event, decision or alert to an ATLAS technique.

## 41. Three thin console views filled in (2026-12-20)

- Identity explorer: granted items next to the requests made under a delegation (`packages/aigov/grantuse.py`,
  `GET /ai/delegations/{id}/requests`, `tests/test_ai_grantuse.py`). Bounded, read-only, worded as requests, not use.
- Agent activity: a run's records drawn on one time axis, one mark per record. Marks, not bars: nothing is measured.
- Threat references: framework identifiers can be browsed and filtered; ATLAS shows kind and tactic.
- Cloud and collectors: unchanged. There is still no cloud inventory, and importing one is a new capability.
- Not built: cost and token use (never recorded); use as distinct from requests (needs observed events tied to a grant).

## 42. Cloud identifiers from operator-supplied listings (2026-12-20)

- Migration 0028: `ai_cloud_imports` (append-only) and `ai_cloud_resources`. `packages/aigov/cloud.py` reads three
  documented listing formats (AWS tagging list, Azure resource list, Google asset list); field names read from the
  providers' pages today, with what they did not confirm written next to each format in the guide.
- Kept: identifier, account, type, region, the value of one operator-named owner tag. Nothing else, and not the file.
- Derived on read: age of each account's newest export, identifiers with no owner, identifiers missing from the newest
  export (kept, never deleted), type names on a short maintainers' list of AI service prefixes.
- Console: the cloud view lists accounts, identifiers and imported files and has an import form.
- Not built: links to agents or assets, graph or RDF projection, any rule over cloud records. No file from a real
  cloud command has been read; the bundled listings are synthetic.

## 43. Person-declared links between agents and cloud identifiers (2026-12-20)

- Migration 0029: `ai_cloud_links`. The application role can insert a row and set only its withdrawal columns.
- `packages/aigov/cloud.py`: `declare_link`, `withdraw_link`, `links`. A link is one person's statement ("runs on",
  "uses"); what its resource and agent look like now is derived on read, including "not in the newest export".
- Console: the cloud view lists the links of the selected account and has a form to record or withdraw one.
- Not built: observed or suggested links, links to tools or assets, graph or RDF projection, second-person acceptance.

## 44. Migrations from empty, repeated at 0029 (2026-12-20)

- All 29 migrations applied to a new scratch database: version 0029, 71 tables, 61 with forced row-level security.
  The ten tables without forced row-level security are the same ten as at 0025 (shared reference tables, `tenants`,
  `users`, `outbox`, `alembic_version`); every table added since has it.
- Downgrade to 0027 (68 tables) and upgrade again (71) both ran. The scratch database was dropped afterwards.
- Not checked: a downgrade below 0027, and an upgrade of a database that holds data.

## 45. Inventory filters answered by the server (2026-12-21)

- The AI inventory view sent no filter and filtered the 50 rows it had loaded. It now passes status and approval to
  `GET /ai/assets` and a new `status` filter to `GET /ai/tools`, and reads further pages on request.
- `tests/test_ai_inventory_filters.py`: a match beyond the first page is reached; an unknown value matches nothing.
- Not built: search by name or owner, and a total count of matches.

## 46. The declared AI inventory, drawn (2026-12-21)

- The temporal graph view draws the records `GET /ai/dependencies` returns (current, or a kept snapshot): identities
  and agents, delegations, tools and destinations, with a line per declared relationship. No new route or query.
- Selecting a box (pointer or keyboard) shows only its relationships and names them in a sentence. State is written
  in each box; a dashed outline repeats it, colour carries none of it.
- Above 120 records nothing is drawn and the view says so; the tables stay. Checked by the browser test and the
  accessibility pass at three sizes.
- Not built: a layout for large inventories, lines for "runs on", "acts as" and "narrows", a drawing of change
  between two snapshots.

## 47. Every migration down to base and up again (2026-12-21)

- On a scratch database: upgrade to 0029, then downgrade one revision at a time to base. All 29 downgrades ran and
  left only `alembic_version`, no function and no type in the public schema.
- Upgraded again and compared with a freshly migrated second database: the schema dumps are identical (2,237 sorted
  lines each), with 64 row-level-security policies and 234 table grants to the application role in both.
- Done by hand, not by a test: it needs a role that may create databases. Both scratch databases were dropped.
- Not checked: any downgrade of a database that holds data. A downgrade drops tables, so it would lose that data.

## 48. Owner decisions of 2026-12-21; D-11 built

- The owner answered yes to D-9, D-10, D-11, D-12 and D-13. D-9 asks which of two designs, so it is asked again.
- D-11: `packages/core/audit.py::audit_many` appends entries in chain order with the lock taken once;
  `packages/detection/engine.py::_write_finding_batch` writes up to 500 new alerts in one statement.
  `tests/test_batched_alerts.py`: the alerts and audit entries equal the single path's on a second tenant, the chain
  verifies across batch boundaries, and suppression, update, a repeated key and an empty batch behave as before.
- Measured: 4,000 alerts in 0.75 s against 12.7 s (2,000 assets, one run each). The 120,000-asset run was not repeated.
- Open: D-10, D-12, D-13 approved and not built; D-9 waits for the choice.

## 49. D-12 built: several sessions for the additions of a large graph write (2026-12-21)

- `GraphStore.write_groups` and the batched branch of `project_tenant`: node batches over up to four sessions, then
  edge batches, then removals in one session. `ACIP_GRAPH_WRITE_SESSIONS` (1 to 8, default 4); 1 is the old path.
- A refused batch is written again in one session afterwards. ADR 0002 amended.
- Tests: same graph as one session writes, phase order, a refused batch repaired, a stop in the edge phase repaired.
- Measured on 20,000 assets: about 21 to 25 s with one session, 14 to 15 s with four. Not measured on 120,000.
- D-10: the roadmap asks which pattern, and the only candidate on record is AI rule AI-01 in shadow mode. Asked.

## 50. D-9 built: background validation in bounded steps over one kept graph (2026-12-21)

- The owner chose: keep the generated graph between steps; D-10 a new core destination rule in replay only; D-13
  Ed25519 signatures.
- Migration 0030: status `running`, progress columns, `semantic_validation_graphs` (the job's working copy).
- `packages/semantic/jobs.py`: build once, check 500 nodes per batch, hand over after 60 s, delete the copy with the
  verdict. The verdict now describes the records at `built_at`. A graph with a blank node is checked whole.
- `tests/test_semantic_jobs.py`: same verdict and results as checking whole; records changed mid-job do not change
  it; a kept graph that no longer matches its hash fails the job; no other tenant sees a part.
- Measured on 1,500 assets (see docs/performance.md). Not measured on the 10,000-asset tenant; memory per step is
  still the whole graph.

## 51. D-10 built as a candidate: an unlisted outside destination, replay only (2026-12-21)

- `packages/detection/candidates.py`: `unlisted-destination` reads the stored Suricata and Zeek records, and counts one
  candidate alert per asset, destination address and day when the source is inside the ranges the requester calls
  internal and the destination is outside them and outside the supplied list. `GET /detection-candidates`,
  `POST /detection-candidates/unlisted-destination/replay`; a panel on the alert triage page.
- It is not a rule: not in `rules.RULES`, not imported by the engine (a test checks), writes no alert.
- Limits, stated in every result: sensor alerts and notices are not connection logs; no record shows a transfer;
  the asset is the one the operator's map named; the ranges and list are per replay and not stored.
- The bundled sensor files hold only inbound records, so the demo replay finds no candidate; the test builds
  synthetic outbound records.
- Open for the owner: whether it becomes a rule, and then where the internal ranges and the list are kept.

## 52. D-13 built for collectors: machine credential and Ed25519-signed event batches (2026-12-21)

- Migration 0031: `machine_credentials` (public key, digest, revocation columns only updatable), `ai_event_batches`
  (append-only, one row per accepted signed batch), `ai_events.batch_id`.
- `packages/aigov/machine.py`, `apps/api/routes/machine.py`: register, list, revoke (tenant administrator);
  `POST /ai/events/signed-batches` authenticated by the signature, tenant connection for the named tenant, credential
  found under RLS. New role `machine_collector` with the single permission `ai.events.import_signed`; policy version
  `mvp-2026.12.3`.
- `scripts/sign_batch.py`: local key generation and header signing; sends nothing. New dependency `cryptography`
  (Apache-2.0 OR BSD-3-Clause) with `cffi` and `pycparser`, pinned; the licence gate passes.
- Console: a panel under AI activity, Cloud and collectors; coverage shows signed events per collector.
- Tests: `tests/test_machine_credentials.py` (4), isolation list extended, one browser step.
- Not built, each needing a decision: a machine credential for decision requests, refusing unsigned batches, key
  expiry or rotation, a per-credential rate limit. The five-minute window is my default.
- Not done: no run against a real collector; the route was not measured under load.

## 53. Checked without a decision: migrations from empty at 0031, event intake measured (2026-12-22)

- Migrations 0001 to 0031 applied to an empty database: 74 tables, 64 with forced row-level security.
- `scripts/ai_intake_perf.py` (`make perf-ai-intake`): intake of new AI events, a person's import against a signed
  batch, taking turns. About 100 events per second one at a time, 430 to 500 in batches of 100, 940 to 1,070 in
  batches of 2,000. The signature check cannot be told apart from the noise. Figures in `docs/ai-governance.md`.
- Found: five statements per new event; no single slow statement. Sending them in sets was not tried (needs a decision).
- Not measured: several clients, a network hop, duplicates, a large tenant. One 8.7 s batch is unexplained.

## 54. Background validation measured at 10,000 assets: a slow lookup found and fixed (2026-12-22)

- The stepwise job of D-9 was never measured above 1,500 assets. At 10,000 assets (489,484 triples) it was heading for
  about an hour, six times the whole-graph check.
- Cause: pyshacl searches the given node list from the start for every target of every shape. Fix in
  `packages/semantic/export.py`: membership from a set (`_FocusNodes`), ontology added once per step
  (`with_ontology`). Same results; one more test.
- After: 834 s in 13 steps, longest 69 s, 1,374 MB peak. Whole graph in one call the same day: 656 s.
- No decision was needed: the design the owner chose (keep the graph between steps) is unchanged.
- Open: the 60 s step budget is my default; most of a step is re-reading the kept graph.

## 55. D-11 and D-12 measured at 120,000 assets (2026-12-22)

- Two runs of the baseline on new 120,000-asset tenants. Worker after the inventory import: 74.6 s and 57.0 s,
  against 113.8 s before. Timed apart in the second run: finding detection 1.4 s (31.2 s before), projection
  50.5 s (78.4 s before), risk 5.1 s.
- The audit chain of both tenants verifies in full after the batched writes.
- No code changed. Figures and limits in `docs/performance.md`.

## 56. Event intake from several collectors: a row queue found and removed (2026-12-22)

- `scripts/ai_intake_perf.py` now also sends signed batches from 1, 4 and 8 processes at once, in three layouts.
- Found: the per-event update of an agent's `last_seen_at` kept the agent's row locked until commit, so collectors of
  one agent queued: about 340 events per second with four collectors instead of about 2,000.
- Fixed in `packages/aigov/service.py::import_events`: one update per agent at the end of the batch, same stored value.
  New test `test_an_agent_is_last_seen_at_the_latest_stored_event_whatever_the_order_within_a_batch`.
- Left as it is and documented: collectors writing into one run still queue on the run's row.
- The single 8.7 s batch of entry 53 was not seen again and is still unexplained.

## 57. Signed batches reviewed independently and hardened; two reviewers at once tested (2026-12-22)

- A separate read-only review of D-13 found no bypass, no cross-tenant effect and no storing replay, and these defects,
  all fixed with tests: a revoked key (or a replayed request of one) could add an audit entry per request, now once
  per credential and hour per process; headers and time are now checked before the body is read and before a
  connection is taken; public keys of small order are refused at registration; a deeply nested body and an unreadable
  event whose id holds a NUL or half a surrogate pair no longer give a server error (the second also on the person's
  import path); ids in capitals verify; the route is rate-limited by address.
- Left and documented: a timing difference for an existing credential id; the general rate limiter's keying.
- New test: an approver and an administrator decide one held request at the same moment: one decision, one audit entry.
- Coverage measured: 96% of 9,796 statements (was recorded as 95% of 2,886 long ago).

## 58. Independent reviews of D-9, D-10, D-11 and D-12; fixes and what is left (2026-12-22)

Four read-only reviews, one per decision. No serious defect in D-11 or D-12.

Fixed, each with a test:
- D-9: the text form of the graph was split with `splitlines()`, which also cuts at U+2028, U+2029, U+0085 and form
  feed. One such character in any name made every step after the first fail, so that tenant never got a verdict
  (it failed closed, never a wrong pass); the N-Triples export had the same fault. Now split on the line feed only.
- D-9: two people asking for a validation in the same moment gave one of them a server error; both now get the one job.
- D-10: an IPv4 address written inside IPv6 (`::ffff:10.0.0.5`) is read as that IPv4 address; destinations that are
  multicast, loopback, link-local or reserved and not on the list are their own group (`destination_not_routable`)
  instead of candidates.
- D-11: the batched-against-single comparison now also covers each alert's finding, its key and its window.
- D-12: a counter in the refused-group test was shared by threads without a lock (a rare false failure).
- The rate limiter forgets callers idle for a minute; tests for the limit itself (there were none).

Known and left, because the fix is a design choice or cannot be shown here:
- D-9: a step may run longer than the worker's message lease (both 60 s). With two workers and the first one killed
  mid-step, the job stays `running` until a person asks again; nothing recovers it automatically, and a job whose
  step always dies (for example out of memory) cannot be cancelled. Needs a choice: shorter steps, a longer lease
  for this message, or an expiry.
- D-9: pyshacl applies the node filter to nested shapes too; a future shape using `sh:node` or
  `sh:qualifiedValueShape` across batches could pass wrongly. No shape does today.
- D-10: a replay without an interval reads all the tenant's sensor records up to the limit before refusing.
- D-11: with three or more candidates on one key and differing evidence in one batch, the batch and the single path
  would differ. Not reachable with the one finding rule that exists; matters if a second rule is routed through it.
- D-12: every Neo4j error, not only a lock refusal, sends a group to the second pass, so a persistent fault is
  reported late; workers have no stop flag; the returned statistics are not recorded by the worker.

## 59. Independent reviews of the AI decision path, the audit and retention checks, and every import (2026-12-22)

Three more read-only reviews. Fixed, each with a test unless noted:

AI decision path (policy version is now `ai-authz-2026.12.2`):
- A request id used again for a different request was answered as a repeat: allowed, not charged, without limit, and
  an approval for the first could release the second. It is now refused (409 `request_id_reused`), nothing decided.
- Leaving the resource out of a request skipped the grant's resource list and classification ceiling. Now
  `DENY resource_not_named`.
- A revoked grant was compared with the application's clock, so a clock behind the database's, or a request waiting
  while the revocation committed, could still be allowed. Revoked is now revoked whatever the time.
- Two denied requests raising the same alert in the same moment gave one a server error. (No test: needs a race.)
- A graph write group refused for a reason other than a lock wait is no longer tried again group by group.

Audit and retention:
- `GET /audit/verify?after_seq=N` answered `ok: true` for a check of only what follows N, so an entry changed before
  N was not seen by that call. A continued reply is now `ok: null` with `ok_after_seq`; the console concludes a pass
  only after following every window from the start.
- A legal hold placed while a retention run was deleting was confirmed although the run went on. A deleting run now
  holds the settings row, so the hold waits for it and a later run sees it. (No test: needs two transactions in step.)
- The audit hash used the session's time zone; a changed server default would have shown every entry as broken. Now UTC.
- Two anchor writers could append an older head after a newer one, leaving the file "out of order" for good. The head
  is now read under the file lock. (No test.)
- The retention preview counted up to 10,000 rows while a run deletes up to 100,000; both use the run's limit now.

Imports (new `packages/core/storable.py`, `tests/test_unstorable_input.py`):
- Valid JSON can carry what PostgreSQL cannot hold or give back: a NUL character, half a surrogate pair, NaN, a time
  near year 1 or 9999. Each of these ended as a server error, in some cases after part of the work, and a stored time
  beyond year 9999 would have made a list unreadable for good. Every contract now refuses them; quarantined copies are
  stored with the characters replaced; the sensor parsers, SBOM, ML-BOM, SPDX, inventory and cloud readers answer
  wrong types, deep nesting and over-long fields with a rejection; what still reaches the database is answered 422.
- The sensor parsers kept some fields without checking their type, so an object could be stored in an allow-listed
  field. A kept field must now be a text, a number or a short list of those.

Known and left:
- AI decisions: a repeat of a request is decided again and stored as a new decision, not answered from the first;
  a second person re-sending an identical held request lets the first person approve that copy; `_reserve` does not
  look at revocation again between the read and the charge (the request lock covers one request id only).
- Audit: `GET /audit/anchors` still counts over the whole log per request; an export file can outlive its row if its
  removal fails after commit; a `retention.run` message queued before the schedule was switched off still runs.
- Imports: `/imports/assets` and `/imports/sbom` do their database work on the event loop and the inventory sections
  have no item limit; the body limit trusts `Content-Length` except on the signed intake; an evidence file is written
  before its row.

## 60. Independent reviews of sign-in and isolation, the worker and detection, retrieval and specialists (2026-12-22)

Found sound: no path across tenants, no query built from input or model output, tokens re-checked on every request,
every policy has both USING and WITH CHECK, self-approval is refused by user id in every flow, R3/R4 always denied,
182 handlers scanned and the six without a permission check are intentionally so.

Fixed, each with a test:
- Worker: a batch of 20 shared one 60-second lease, so a slow first message let a second worker run the rest at the
  same time, and a worker that had lost its lease could put a finished message back in the queue or mark it dead.
  The lease is now taken afresh when a message's turn comes (longer for work that is meant to run long: validation
  steps, projections, retention, re-matching), a message taken over is left alone, and only the holder records a failure.
- Worker: a message whose handler never returns (the process dies each time) was claimed for ever and sat in every
  batch. It is closed after the allowed attempts.
- Worker: a database error was stored with its statement's values; now by class only.
- Request bodies are counted as they are read, so a body sent in pieces without a length is cut off at the limit on
  every route (before: only where the length was declared, and on the signed intake).
- Retrieval: two alerts of one rule, or two findings of one advisory, on different assets were flagged as conflicting
  records. They are not the same thing (claim check `structured-2`). `_` in a search term was a LIKE wildcard.
- The verification specialist gave the audit chain's verdict to a role that may not read the audit log.
- Events of one import are evaluated in the order observed, so which event an alert shows no longer depends on row order.
- A legal hold placed during a deleting run: test added for the fix of entry 59.

Known and left (each is a design choice, or cannot be shown here):
- Sign-in: there is only the development sign-in; a deployment that does not set `ACIP_ENV=production` accepts it.
  In production nothing issues a token until OIDC exists. The rate limit can be sidestepped (threat model updated).
- Plans: a wrong digest sent with an approval moves the plan to INVALID for good; the author's role is not looked at
  again at approval; one tenant's reference-data sync refreshes shared rows but re-matches only that tenant.
- Worker: an enqueue that coincides with a pending message being claimed before the enqueuer commits is not seen
  until the next change; retention scheduling can skip a day after a crash between two steps.
- Detection: an alert update writes no audit entry; a later, lower-severity event of the same control and day lowers
  the alert; a burst longer than a day has its alert rewritten from the last day's events; two workers on one asset's
  events can raise two alerts until a later import merges them.
- Retrieval: a claim's sentence is not bound by its checked facts beyond naming one value of the record, and
  `uncertainties` are passed on unchecked; safe only while the mock provider writes them. A record's own identifier
  is put into the sentence as it is. Incidents, controls,
  obligations and evidence are word-matched without a window. Eight assets with long identifiers exceed the token budget.
- Specialists: the time budget is measured, not enforced.

## 61. Independent reviews of advisory matching, compliance and exports, the graph reads and the what-ifs (2026-12-22)

Three more read-only reviews. Fixed, each with a test:
- OSV: `introduced: 0` is read first wherever the file lists it. Before, a fix listed ahead of it made "every version
  affected", and a later start listed ahead of it lost the versions below that start. Other orderings are still read
  as given (see below).
- A scoped npm name (`@scope/name`) without a version was read as a package with no name, so an OSV record that gave
  ecosystem and name only was skipped without a finding.
- A version's letter suffix became a further number: `2.4a` equalled `2.4.1`. It now lies between `2.4` and `2.4.1`.
- A list of affected versions was compared as text only: `2.0.0` or `v2.0` did not match a listed `2.0`. Readable
  versions are compared as versions; a component with no version is a candidate.
- Export check: without the key the result is `ok: None` and exit code 2 (before: a pass, also for a bundle whose
  files and manifest were rewritten together). A name that occurs twice in the archive is a problem. An artifact whose
  content no longer has the hash it is filed under is a problem. The wording no longer suggests the HMAC shows who made it.
- Compliance derivation: an evidence result, an applicability or a control status this code does not know is
  `unknown`, never a pass (the database constraints already refuse them; this is the second line).
- Graph impact: "only through a redundant dependency" was decided within the steps asked for, so a service one step
  away over a fallback was marked although a longer route without one existed. The search without fallbacks now goes
  as far as a path may; cut off at its limit, the mark is `null` ("not established"). More than 500 supported services
  now say `truncated`.
- Network measures: two services that depend on each other were listed as joined by a bridge. PageRank is declared
  as computed by iteration to its tolerance, not `exact`.
- Protection ranking: stated costs of 0.1 and 0.2 did not fit a budget of 0.3 (binary fractions).
- AI what-if (`ai-whatif-1.1`): 1,200 chained delegations exhausted the stack; a chain longer than a decision accepts
  was counted as usable. Both are now refused by name, a loop first.
- Retrieval: the number of question words beyond the twelve searched is reported, and said in the abstention.
- A CVE that NVD later marks Rejected is still quarantined, and the applicability an earlier NVD copy gave it is now
  emptied (as for a withdrawn OSV record), so its findings close at the next match. An older rejection changes nothing.
- A component CPE with an update field (`1.0:rc1`) was compared as the plain release; it is now a candidate.
- An evidence validity date without a time zone is refused (it was read in the session's time zone).
- `Q_DELETE_UNREFERENCED` was missing from the list the tenant-binding test reads (it does bind the tenant).

Known and left (each needs a decision, or more than a correction):
- Matching: Debian and Ubuntu releases share one package URL, so a fixed build of one release can match the range of
  another; NVD and OSV compare each other's modification times on a shared CVE row; manually imported inventory never closes the old version's findings; a CVE dropped from KEV stays marked;
  OSV events in an order other than "0 first" are read as written; a vendor-independent alias applies to a component
  that names another vendor; the alias rule that removes a version suffix can join different product lines
  (`windows 10` and `windows`), which a person must refuse.
- Compliance: an obligation reads `pass` while a mapped control fails if the reviewer left that mapping a draft (the
  drafts are in the reason; an existing test fixes this as intended); evidence that is a reference and a hash, with no
  content held, counts once accepted; the person who registered evidence may accept it when another person linked it;
  an export holds audit rows and any holder of
  `export.create` may download any export of the tenant, including a role without `audit.read`; exports and status
  reads hold every accepted artifact in memory and re-hash them on each read; `/controls` and `/obligations` are not paged.
- Graph and what-if: the AI what-if lists "affected" agents too widely for an unavailable tool and not at all for a
  paused agent whose task another agent still meets (impact stays "unknown"); a delegation's own depth limit is not
  in the snapshot; asset names break ties in a ranking and are not in the digest; the work limit of a simulation
  counts assets and trials, not services and relationships.

## 62. Independent reviews of the console, the semantic layer and the policy and plan path (2026-12-22)

Fixed, with a test where the code has one (the console wording is covered by the end-to-end run):
- Console, control scope: the form offers the newest 200 assets, and saving sent only what was ticked there, so an
  asset in scope that the form could not show was removed unseen. Such an asset is now kept, and the form says so.
- Console, every view: rows loaded for one filter or record stayed on screen when the request for another failed
  or was still loading. Rows are now kept only for a reload of the same request.
- Console wording: a SHADOW decision in a list says "would allow / would deny"; an anchor problem that is in the
  anchor file is no longer worded as a changed log, and unchecked HMACs are said; an empty but cut-short list of
  alias suggestions, run gaps or requests outside a grant is "none among those read"; a delegation that has not
  started is not "active"; a ranking of pairs is not called single assets; the reason a rule is unmapped is shown;
  the cloud tab is "Listings", not "Coverage"; an asset without an assessment no longer says "no findings".
- Console: a list that shows only its first page says so, and a failed request for the graph's start nodes is shown
  as a failure, not as an empty inventory.
- Ids: an id in upper case was accepted and then compared as text, so the same asset written twice made a plan
  DENIED, and a cited run read as removed. Contracts now store ids in lower case.
- JSON-LD export: values of one property came out in the order the rows were read; they are sorted.
  `max_per_kind=0` meant no limit.
- README: it said policy denies any plan against an OT or safety-critical asset. The engine denies every action that
  changes, isolates or pauses one; two internal records (a patch review task, a request to review an account) may
  name one. The README now says what the engine does. Whether those two should be refused too is the owner's call.

Known and left:
- Policy and plans: see the README point above; a raised class ceiling would allow an R3 action under the R2 rule's
  name (not reachable: nothing passes a ceiling); the approval digest leaves out `incident_id` and the stored policy
  decision (no route changes them); approval re-evaluates policy with a fixed role, so the author's later demotion
  is not seen; a wrong digest ends the plan (entry 60).
- Semantic layer: the view is built by about 35 queries that each see their own moment, so an import in between can
  make consistent data fail validation; an alert can point at a finding the view leaves out; three imported
  relationships are emitted as `Declared` where the ontology's own words say `ImportedClaim`, and `observedAt` is
  put on assertions that are not observations (both need a new `MAPPING_VERSION`); `ev:Evidence` is a subclass of
  `prov:Entity`, the one axiom that ties a module to a published ontology.
- Console: lists without a paging control now say "only the newest N are shown; more exist", but offer no way to
  the next page (import jobs, quarantine, incidents, plans, evidence, assessments, the audit list, the AI lists);
  three numbers in text equal backend constants but come from no response field; exports are called
  "signed" for an HMAC.

## 63. Independent reviews of risk scoring, rule quality, and the AI rules, baselines and overview (2026-12-22)

Fixed, each with a test unless it is wording:
- Risk: the last score of a finding that has since closed was shown as current on the asset page and ranked by the
  priorities specialist, which also put findings without a score first. Both now read open and candidate findings
  only; the specialist lists scored ones. Reading the assessments list queued a whole-tenant recomputation on every
  call once a closed finding's control gap had expired; only findings still scored are asked about now.
- Risk: a CVSS, EPSS or control-gap value that is not a number is a missing input (it reached the score as NaN and
  would have stopped the tenant's recomputation); criticality is kept in range; the synthetic feed refuses such
  values. A score whose control gap comes from a confirmed drift alert says so and no longer names reviewed controls.
- AI rules (`ai-rules-2026.12.4`; AI-05, AI-06, AI-08 revision 2): a restricted request that names no run, a model
  version reported for an unregistered workload or one with no registered version, and a retrieval that names no
  workload are `insufficient_evidence` (before: `no_finding`, and for the last a finding about "None"). When the
  window holds more records than are read, no rule says `no_finding`.
- AI overview: the decision groups now add up to the number counted at the cap; two fixed sentences that were not
  true (tokens "not stored", "no cloud inventory is imported") are corrected; "in force" says what it means.
- Rule quality view: a share from fewer judged alerts than the minimum is marked as too few, in both tables.

Known and left:
- Risk: a shared feed sync recomputes only the tenant that ran it; expiry by time alone is noticed only when the
  assessments list is read; a stale EPSS is not flagged; a score can be produced from criticality, exposure and
  control gap alone (coverage 0.5, uncertainty high); the explanation rounds inputs to two decimals; rows of closed
  findings stay stored.
- Rule quality: the latest label is chosen by transaction start time; a merged burst's closed duplicate still
  counts; the threshold comparison stops after twelve steps without saying so.
- AI rules: the cap drops the newest part of the window; AI-10's decision lookup has limits of its own that can
  produce a false "no decision"; AI-07 and the record queries are cut without entering `complete`.
- AI baselines: with more than half the history days at zero the usual range collapses to a small constant, so an
  agent that runs on some days only is marked above range on each of them; a day without events and a day without a
  collector are both zero; the reads are capped without a flag. Nothing reads a baseline, so this misleads a reader
  only. It needs a rule for sparse histories, which is a design choice.
- Related records: each join keeps the oldest 100 without a flag; a run name shared by two collectors joins as exact.
- Unbounded reads: collector coverage and first-seen dates scan all AI events; several lookups compare ids as text.

## 64. Independent review of the incident workflow and the AI data security records (2026-12-22)

Fixed, each with a test:
- Incident status: two changes at once both passed the transition check on the same reading, so a closed incident
  could end as "investigating" or be closed twice. The row is now locked for the change. The same lock is taken when
  a memory revision or a component version is decided, where an approval and a rejection could both land.
- Evidence could be added to a closed incident (409 now). An incident's disposition had no length limit.
- Risk explanation: a small EPSS is printed with four decimals (0.004 was printed as 0.00). The threshold comparison
  of a rule says when measured values lie above its last row.

Known and left (the first three are questions of who may see or do what, so they are the owner's):
- A person who may ask for a retrieval check can read the stored reason of a refusal afterwards: the list of checks
  and a document's history need only `tenant.read`. The check's own answer stays `not_available`.
- A memory proposal's answer names, per source document, whether it is unknown, revoked or trusted.
- Restoring an earlier memory revision is done by one person, who may be the one who proposed that revision.
- An alert can belong to several incidents, and the alert list then names one of them arbitrarily; a closed alert
  can be reopened; changing only the note of a triaged alert writes no label.
- Revoking a component overwrites who approved it and when (the audit log keeps both); a re-import replaces the
  recorded importer, which is the person the self-approval check looks at.
- The component and memory views are cut at 2,000 and 500 rows without saying so; timeline entries with the same
  time have no fixed order.

## 65. Independent review of pagination and the operator scripts (2026-12-22)

Pagination: nothing found (cursor decoding, tie-breaks, limits, the bounded search and the pre-cut page all hold).

Fixed in the scripts, each with a test unless noted:
- `check_image_digests.py`: when no pinned image is found at all, the exit code is 2 and the summary says nothing was
  checked (before: 0 and "no pin is behind its tag").
- `audit_anchor.py`: `verify --no-key` exits 2, since the anchors' HMACs were not checked; `write` exits 1 when the
  anchor file is ahead of the log (the log is shorter than what was anchored); a database with no tenant exits 2.
  The last two are not covered by a test.
- `verify_export.py`: the key can come from `ACIP_EXPORT_SIGNING_KEY`; an empty key is no key (before: an HMAC with an
  empty key could pass).
- `retention.py`: when removing files fails after the deletion has committed, the report of what was deleted is kept
  and the file error added to it (before: the report was replaced by the error). Not covered by a test.
- Incident timeline entries with the same time have one order; an alert in several incidents names the same one each time.

Known and left:
- `audit_anchor.py` uses the development key from the repository when `ACIP_AUDIT_ANCHOR_KEY` is not set and the
  directory comes from `--dir`; the production check only looks at the configured directory.
- `restore_drill.py` accepts the backup URL and a password on the command line (environment variables exist), and
  `--no-graph` leaves out one comparison and still exits 0.

## 66. D-10 made a shipped rule by owner decision (2026-12-22)

The owner decided: make the D-10 destination candidate a live detection rule that raises alerts, with its internal
ranges and allowed-destination list set per tenant and stored in the database.

Built:
- `packages/detection/destinations.py`: the address logic the rule and the replay share (`classify`, one group per
  record) and the tenant's settings (`get_settings`, `put_settings`).
- Migration 0032, table `destination_rule_settings`: one row per tenant, two lists of at most 50 networks, a version.
  RLS as every tenant table; in `TENANT_DATA_TABLES` and the isolation test.
- Rule `unlisted-destination` 1 in `rules.RULES`: one alert per asset, destination address and day (UTC), severity
  low, not mapped to a technique. The engine reads the tenant's settings once per import that holds a sensor record
  the rule can judge. Without an internal range the rule raises nothing.
- `GET` / `PUT /detection-rules/unlisted-destination/settings`: read with `tenant.read`, set with `tenant.admin`,
  with the version the caller read (409 when it changed). The audit entry holds the counts and a digest of the
  lists, as every audit entry does; the lists themselves are in the table.
- The replay stays what it was (ranges from the request, nothing stored) and now names the shipped rule.
- Console: the settings and their state on the alert page, a form for a tenant administrator.
- Tests: `tests/test_candidate_rules.py` (rule from stored settings, one alert per asset, destination and day, no
  alert without settings or for another tenant, same count as the replay, refusals, conflict, switching off).

Choices made here that the owner did not state, to confirm or change:
- Severity is always low. The record's own severity is relayed by `sensor-high-severity` where that applies.
- Only a tenant administrator sets the ranges, alone (no second person).
- A settings change applies to records imported afterwards. Stored records are not judged again and alerts already
  raised stay open; nothing is back-filled when a tenant first sets its ranges.
- An empty internal list switches the rule off for the tenant.
- The settings table keeps the current lists only. The audit log shows who changed them and when, with digests;
  earlier lists cannot be read back.

Known and left:
- The rule has run on synthetic records only. Nobody has judged an alert of it, so its quality is unmeasured.
- It sees only what a sensor wrote a record about. A destination no sensor alerted on is never seen.
- The asset is the one the operator's map named; the rule does not know which address it was mapped from.
- Address translation in front of the sensor hides the real source; such records fall in "source not internal".
- The same record can raise this alert and a relayed sensor alert; they are two alerts.
- Rule replay (`replay.py`) and proposals still cover only the burst rule.

## 67. Machine credential for agent runtimes, by owner decision (2026-12-22)

The owner approved, in a dialog: agent runtimes sign their decision requests with a registered Ed25519 key instead of
signing in as a platform user. Not approved in the same dialog and left as they are: AI-01 to alerting, refusing
unsigned batches, batching AI event intake, the audit lock, an AI export history.

Built:
- Migration 0033: `machine_credentials.kind` gains `agent_runtime` with `agent_ref`; `ai_decisions` gains
  `machine_credential_id` and `request_signature_sha256` (unique together).
- `machine.accept_decision` and `POST /ai/decisions/signed`: same headers and order of checks as the signed batch
  intake, its own message version, one decision per signed request, bound to one agent, reduced answer.
- Role `machine_agent_runtime` with the one permission `ai.propose_signed`; no person holds it.
- `service.evaluate` records the credential; `decide()` is unchanged and does not read it.
- Console: kind and agent on the credential form and list. `scripts/sign_batch.py sign --decision`.
- Tests: two in `tests/test_machine_credentials.py`, and the role test extended.

Choices made here, open to change: one agent per credential; the agent must exist at registration; the answer leaves
out the stored facts and the alert; a review asked for by a runtime can be decided by any reviewer; the 5-minute
window; a wrong-agent use is recorded once an hour per credential.

Known and left:
- A credential stays bound to an agent reference after that agent is removed from the inventory; requests then end
  in the usual deny for an unknown agent.
- A captured signed request cannot be sent again once decided, but a request that ended in an error before a decision
  was stored (OBSERVE mode, a reused request id) can be sent again within the window and gets the same error.
- Downgrading 0033 keeps runtime credentials as rows nothing can use; upgrading again then needs them removed first.
- No rate limit per credential; the general limit keys these routes on the caller's address.

## 68. The AI part of the graph widened, by owner decision (2026-12-22)

The owner approved widening the graph and chose all four kinds offered: model components, documents, cloud resources,
and requested-tool edges.

Built:
- Projection `projection-3.5`: nodes `AiComponent`, `AiDocument`, `AiCloudResource`; declared edges `USES_COMPONENT`,
  `MAY_RETRIEVE`, `STATED_LINK`; derived edges `REQUESTED_TOOL`, `REQUESTED_DESTINATION` (asserted false).
- Migration 0034: two indexes on `ai_decisions` so a requested edge is one probe per agent and tool or destination.
- A projection is queued when components or documents are imported, a component is approved or revoked, a document is
  revoked, a cloud link is declared or withdrawn, a listing is imported while a link stands, and when a decision is
  the first for its agent and tool version or destination.
- RDF: `ai` module 1.1.0 (three classes, twelve properties), three shapes and a changed link-kind shape,
  `semantic-mapping-1.4` (three entities, five relationships), five invalid cases, CQ-19 changed, CQ-20 and CQ-21 new.
- Tests: `tests/test_ai_graph.py` (4), `tests/test_semantic.py` updated.

Choices made here, open to change:
- A cloud resource is in the graph only while a person's link to an agent stands, not the whole listing.
- A requested edge counts every decision asked for, denied ones too, has no count and keeps the first time only.
- A request for a tool version or destination that is not in the inventory gives no edge (there is no node for it).
- Component-to-component dependencies (`depends_on`) are not projected.
- The dependency view, snapshots and what-if were not widened.

Known and left:
- A projection after a first request is a whole-tenant run; a tenant whose agents keep asking about new pairs queues
  one each time.
- The example file `ontologies/examples/valid.ttl` was extended by hand for the new kinds.

## 69. Reviews of the three features of 2026-12-22, and what they changed (2026-12-23)

Three independent read-only reviews: the shipped destination rule, the agent runtime credential, the widened graph.

Fixed, each with a test:
- Agent runtime credential: a tenant administrator could register a key, sign a request with it and approve the review
  it caused, alone. `decide_review` now refuses the person who registered the signing credential.
- Graph and RDF: a linked cloud resource was named by its full identifier, which holds the account, subscription or
  project. Both now show its type and the first characters of the digest of the identifier
  (`packages/aigov/projected.py`); `projection-3.6`, `semantic-mapping-1.5`. A first fix showed the last segment; a
  check of that fix found identifier shapes whose last segment is itself the account, so no part is shown now.
- Graph and RDF: a component whose digest changed after approval still read "approved". Both now read
  `approval_outdated`, derived as the API derives it; no digest is shown.
- A first request queued a whole-tenant projection for any new tool version or destination text, also one the
  inventory does not hold. It now queues only for a pair that can become an edge.
- The requested-edge queries are driven from the decisions instead of every agent and tool pair.
- The earlier test of "the first request queues a projection" never ran that path; it does now.
- Destination rule, version 2: a NAT64 destination is judged as its IPv4 address; `0.0.0.0/8` is not a destination
  outside; an interface zone is dropped from an address.
- Destination settings: a range covering every address, an IPv4 range written inside IPv6 and a zoned range are refused.
  So is any IPv6 range over the two blocks that hold IPv4 addresses. A stored entry that cannot be used is left out and
  named in the settings view while the rest decide, instead of failing the import's detection or switching the rule off.
- The settings note said a change applies to records imported afterwards; a record is judged when detection runs, and
  the note, the runbook and the console now say that.
- Console: after a refused save the stored settings are read again, so a version conflict can be retried.
- `expected_version: true` was accepted as 1.
- The document shape required a classification, which a document record may lack.
- Migration 0033 could not be applied a second time after a downgrade with a runtime credential present. The database
  now only requires that a collector names no agent, so such a credential can still be revoked.
- Rule version 2 has its own alert keys: one duplicate per asset and destination is possible on the upgrade day (runbook).
- A revoked runtime key used within an hour of a wrong-kind refusal left no revoked entry.

Found and left, because each is a choice and not a defect (listed for the owner):
- Suppressing one alert of the destination rule suppresses the rule for the asset, every destination; every suppressed
  record writes its own audit entry. That is how suppression works for every rule.
- Request ids are tenant-wide; a signed request that failed before a decision can be replayed inside the window; the
  signed routes share a rate limit per address; reason codes tell a runtime whether a named record exists.
- A decision stored before its agent was imported gives no requested edge; a first-request projection can be missed
  when it coincides with a running one.

## 70. Review of sector profiles, integration contracts, framework references and two read-only views (2026-12-23)

The one area no independent review had covered. Fixed, each with a test:
- Proposal export: a plan read "reviewed" as soon as it had been simulated, because simulation gives it the digest a
  review is later made against. "Reviewed" now needs a recorded review of that digest. The notice no longer says
  "simulated" for a plan that was not. Export version 0.2.
- Proposal export: the fields `execution_token` (always empty) and `dispatch` (always "none") are gone. The rule is no
  token or command field; an empty slot still shows where one would go.
- Related records of an AI alert: each list is cut at 100. A list that was cut is now named (`complete: None`,
  `cut_short`) and the console says so; an empty result has its own line. Lookups compare ids as ids.
- Adapter: the same instant written with another offset was accepted as a second record; a key is shown as a list,
  not joined with a character a value may hold; a sector id, an address and a category have a length, and an address
  is one line.
- ATLAS tactic names come from the derived file, not from a second copy in code.
- Critical-manufacturing exercise: it records its fixture without a named importer so that its one actor can approve
  it. The result now says that the two-person rule is not exercised there.

Left as it is, for the owner:
- The energy and water exercises pass fixed roles to the plan service. No route runs an exercise, so nobody can use
  that today; it would matter if exercises were ever exposed.
- Events of a run are joined by the run id alone; an event record names no agent, so two runtimes that report one run
  id cannot be told apart there. (Decisions of the same run are joined only for the alert's own agents, fixed after
  the first pass, and the granted-against-requested view now reads only the columns it uses.)
- Records an exercise leaves (plans, a pending review, decisions) carry "synthetic" in their text, not in a label column.

A check of these fixes found the first one still wrong: every refused review attempt (the author's own, a wrong role,
an expired plan) leaves a row with the digest the caller sent, so the export read "reviewed" after an attempt that was
refused. Only an accepted approval or rejection counts now. Also from that check: the export's digest covers its
contract and version; a related-records answer is not "complete" when a run's own view was cut, and each cut list
states its own limit; an address with sign-in details or invisible characters is rejected.

A second check, of those completing fixes, and a measurement (2026-12-25):

- Related records: an event that names another agent under the same run id is no longer joined (an event that names
  none is kept); a named decision that is not found is stated; the note says that unresolved items are those of the
  run id as a whole.
- Granted against requested: a stored outcome that is none of allow, deny or held is counted in its own column
  ("no decision"), so the counts add up; the query orders the rows it cuts.
- Adapter addresses: the host is checked (letters, digits, dots, hyphens, or an IPv6 literal, optional port). A query
  with "@" and no path is accepted again; a host outside ASCII must be given in its ASCII form.
- Export notice: "No accepted review of it is on record", since a refused attempt is on record.
- Decision latency: the first-request check added with the wider graph ran inside the tenant's audit lock and slowed
  denied requests under concurrency on one tenant (about 13 to 16.7 ms median, four processes). It now runs before
  the decision is stored, as one statement; two alternating rounds showed no difference from the earlier version
  that this measurement can show. See docs/ai-governance.md.

An independent check of that commit found no defect. From it: a test now stores an outcome that is none of the three
and checks its own count; the address comment says it checks shape only. The browser run now also stores, has refused
and clears the destination rule's settings, and checks the graph label of a cloud link and the new column.

README: the alert-triage screenshot was taken again from the seeded synthetic demo tenant (2026-12-27); it now shows
the fifth rule and the destination rule's settings, not configured for that tenant.

Performance baseline run again at migration 0034 (2026-12-28, two runs): no request slower in a way two runs can
establish; the worker after an inventory import is faster. One run began with two projection messages refused by a
Neo4j that had just started; they were retried as designed. See docs/performance.md.

Followed up the one open point of that baseline (2026-12-29): the worker after one asset change takes the same time
with the current code as with the code from before D-11 and D-12, measured side by side on one tenant.

## 71. Owner decision of 2026-12-29: the five items left unapproved on 2026-12-22

The owner asked for all five: AI-01 to alerting, refusing unsigned batches, batching AI event intake, the audit lock
rework, an AI export history. Built one at a time.

### AI-01 to alerting

- `packages/aigov/observed.py`: when events are imported, each stored `tool.result_observed` that names an agent and a
  destination is judged against the destination's history at the event's time. Not approved at the time: an alert
  (`ai-01-destination-outside-policy@3`, medium), one per agent, destination and UTC day, later events added to it,
  one audit entry per alert created. Undecided cases raise nothing. `rules.py` stays read-only and uses the same
  `judge`; rules version `ai-rules-2026.12.5`, AI-01 revision 3.
- Related records of such an alert start from the runs of the events it names.
- My choices, for the owner to change: severity medium (the rule's own); grouping by UTC day; an event is judged once
  and a later approval closes nothing; no alert in retrospect for events stored before this change.

### Refusing unsigned batches

- Migration 0035 `ai_intake_settings` (RLS, in the provisioning and isolation lists). `packages/aigov/intake.py`,
  `GET`/`PUT /ai/events/intake-settings`, console control in the collector section. Off by default.
- When on, `POST /ai/events/batches` is refused with 403 and a deny entry in the audit log; nothing is stored.
- My choices, for the owner to change: turning it on without an active collector key is allowed with a warning, not
  prevented; the role is the one that manages machine credentials (tenant administrator); no history table beyond the
  audit entries; the synthetic demo seeding does not pass the API and is not affected.

### Batching AI event intake

- `service.import_events` validates the batch in order, reads what is stored once, inserts the new events in one
  statement and writes their runs in one (`fold_run` carries what a run's events add, in order). Counts, quarantine,
  conflict entries, last-seen times and AI-01 alerts are as before; a test compares a batch with the same events sent
  one at a time, including a repeat and a conflict inside the batch and a run seen first without an agent.
- Measured before and after in turn: 100 events 224 ms to 20.5 ms, 2,000 events 3.4 s to 0.16 s; eight collectors on
  one run 846 to 11,369 events per second. One run each. See docs/ai-governance.md.
- Not changed: two imports that carry the same new event at the same moment still end with one of them refused by the
  unique index, as before.

### The audit lock

- The chain is unchanged: one writer at a time per tenant, the same body and hash. What changed is when a request takes
  the lock. `tenant_conn(..., defer_audit=True)` (every signed-in request, and signed decision requests) holds the
  request's entries on the connection and appends them in one step just before the commit.
- Guards, each with a test: a commit with entries still held is refused (the action does not commit unaudited); a
  rolled-back savepoint drops the entries made inside it, nested ones included; a rollback writes none; holding ends
  with the transaction and on return to the pool; a reader of the log in a request flushes first and so sees the
  request's own entries; six threads on one tenant leave one unbroken chain with each request's entries together.
- Not changed: the worker, the scripts, the signed batch intake and every test that opens its own transaction append
  at once, as before.
- Consequences to know: an entry's time is the end of its request, not the moment of the action (a few ms later, and
  equal for a request's entries); entries of two requests are ordered by who committed first.
- Measured: a denied decision with eight processes on one tenant, median 42 to 49 ms before, 33 to 37 ms after, three
  rounds of three. See docs/ai-governance.md.

### AI export history

- `POST /ai/exports` makes a bundle of the tenant's AI records (17 files with named columns, `scope.json`, manifest,
  HMAC) through the existing `write_bundle`; `GET /ai/exports` lists the stored ones. No new table: migration 0036
  adds the kind `ai` to `exports`, so download, verification and retention are the existing ones.
- Bounded by a window (1 to 366 days) and 10,000 rows a file; a cut file is `complete: false` in the bundle, the
  manifest and the history.
- Console: Governance, Exports (make one, list, download). Browser run extended.
- Found while testing: the downgrade's DELETE ran as the owner under forced row security and removed nothing; it now
  lifts FORCE for that statement.
- Not done: audit entries in the bundle (no index by object; the log has its own check), a history that outlives the
  retention period, a measurement at the row limit.
