# Implementation status

Last updated: 2026-12-08 (fifth pass: evolution programme started; first semantic slice, see [docs/evolution/progress.md](docs/evolution/progress.md)) · Gate reached: **P1 (working MVP)**; Phase 2 in progress, with the open items listed below

Status vocabulary (from the specification): `planned` · `fixture-only` · `integrated read-only` ·
`validated` · `operationally approved`. Nothing in this repository is above **fixture-only**.

## 1. Summary

- Phase 0 and the Phase 1 vertical slice are implemented and tested, and Phase 2 has started with
  controls, obligations and evidence states: 23 of the 100 capability areas are
  `fixture-only`, 77 are `planned` (see [docs/capability-matrix.md](docs/capability-matrix.md)).
- The platform is read-only towards external systems. No connector can write anywhere and the plan
  state machine has no execution state.
- All 20 release-gate tests in the specification now have an implementation and pass (section 2).
- Control and obligation statuses describe the evidence on file. The platform does not certify
  compliance, and only a synthetic demonstration catalog is bundled.
- AI agent governance, first slice (2026-12-20): inventory, deterministic authorization of proposed agent
  actions in OBSERVE / SHADOW / LOCAL_ENFORCE, two-person reviews, runtime event import, a run timeline with
  stated gaps, read-only evaluation of thirteen of sixteen AI rules, destination history, per-agent usual ranges, related records for an alert, document access checked before retrieval and before rendering, memory as reviewed revisions, and AI component records with approvals pinned to a digest. Synthetic fixtures only; it constrains
  nothing outside a bundled demo tool. Tracked apart from the 100 capability areas, whose counts are unchanged:
  [docs/ai-governance.md](docs/ai-governance.md), [checkpoint](docs/evolution/ai-governance-checkpoint.md).
- Added on 2026-12-20, all fixture-only: a structured claim check for the assistant; AI inventory in the graph
  (`projection-3.4`) and the ontology (module `ai`, `semantic-mapping-1.3`); kept snapshots, as-of view and a
  deterministic what-if; a specialist registry (12 of 16 wired); framework reference identifiers with proposed
  links a person can accept or reject (an opinion, not evidence); ML-BOM and SPDX 3 AI profile reading (metadata only, not validated) and document access history; cloud resource identifiers from operator-supplied listings (an inventory with its stated age, not coverage; migration 0028) and person-declared links from them to agents (declared, never observed; migration 0029); the console's twelve AI views with a command center; 16 sector profiles (all 16 exercised by tests with synthetic records); 5 proposed integration contracts (off by default) and an inert
  proposal export. Migrations to 0027, applied from empty on a scratch database. Measured: authorization p95 23 to
  26 ms with one client and 41 to 61 ms with 8 worker processes; about 200 ms with 8 threads in one process, so
  the proposed 100 ms target needs one worker process per core.
- Added on 2026-12-21 after owner decisions D-9 to D-13, all fixture-only: background ontology validation in steps
  with its graph kept while it runs (D-9); a candidate destination rule that can only be replayed and raises nothing
  (D-10); finding alerts and their audit entries written in batches (D-11); graph additions written over several
  sessions (D-12); a machine credential for collectors with Ed25519-signed event batches (D-13, new dependency
  `cryptography`). Migrations to 0031. A decision request from an agent runtime still comes from a platform user.
- Changed on 2026-12-22 by owner decision: the destination candidate of D-10 is now the shipped rule
  `unlisted-destination` and raises alerts (severity low). Its internal ranges and its list of allowed destinations
  are set per tenant by a tenant administrator and stored (`destination_rule_settings`, migration 0032). A tenant
  that has set no internal range gets no alert and is shown as not configured. The rule reads imported Suricata and
  Zeek records, which are a sensor's alerts and notices and not connection logs; an alert does not show that a
  connection succeeded or that data was transferred. Fixture-only: run on synthetic records, quality unmeasured.
- Added on 2026-12-22 by owner decision: a machine credential for agent runtimes. A runtime signs its decision request
  with a registered Ed25519 key bound to one agent (`POST /ai/decisions/signed`, migration 0033) and is told the decision
  only. A signature shows which key signed, not that the runtime is the agent or respects the decision. Fixture-only.
- Changed on 2026-12-22 by owner decision: the AI part of the graph and the RDF view also hold components, document
  records, cloud resources a person linked to an agent, and two "requested" edges derived from stored decisions
  (agent to tool version or destination; "a decision was asked for", never "used"). `projection-3.6`,
  `semantic-mapping-1.5`, `ai` module 1.1.0, migration 0034 (two indexes). Fixture-only.
- Fixed on 2026-12-23 after three independent reviews of the above (progress entry 69): the person who registered a
  runtime key can no longer approve that runtime's request; a linked cloud resource no longer carries its account
  number into the graph or the RDF view; the destination rule reads NAT64 destinations (rule version 2), refuses ranges
  that decide nothing, and a stored entry that cannot be used is left out and named instead of stopping detection.
- Not production-ready. Synthetic testing only; no real tenant data, no deployment, no security review.

## 2. Test results (actual, this environment)

Environment: Linux container (4 vCPU), Python 3.13.18, PostgreSQL 16 (local), Neo4j 5.26 Community
(Docker), Node 22, Docker 29,
Chromium via Playwright.

| Check | Command | Result |
|---|---|---|
| Python tests | `make test` | **514 passed, 0 failed, 0 skipped** (needs PostgreSQL and Neo4j running) |
| Security subset | `make test-security` | **106 passed** (408 deselected) |
| Line coverage | `pytest --cov=packages --cov=apps --cov=workers` | **96%** overall (9,796 statements, 401 missed; measured 2026-12-22). Lowest: `connectors/safe_fetch.py` 41% (the real network path is not exercised by tests), `core/provision.py`, `workers/outbox.py` (long-running loop) |
| Lint | `make lint` | ruff: all checks passed · `tsc --noEmit`: no errors |
| Web build | `npm run build` | succeeded on Vite 7 (one bundle, 649 kB / 208 kB gzip: Cytoscape is not code-split) |
| Browser e2e | `make test-e2e` | **passed** (import → alerts → graph → incident → summary → export → denied plan → simulated plan → approval by a second user → control catalog import → evidence submitted → accepted by a second user → ontology explorer with validation, a background validation and an RDF download → dependency network with declared measures → seeded outage what-if, recorded, rerun with an asset assumed protected and compared → audit → second tenant sees nothing → 100-row registry) |
| Migrations from blank | inside the pytest session fixture | downgrade to base and upgrade to head succeed |
| Demo seed / reset | `make seed-demo`, `make reset-demo` | succeeded; idempotent on re-run |
| Export verification | `scripts/verify_export.py` on the e2e bundle | manifest hashes and signature verified |
| Docker Compose demo | `make demo-test` (`scripts/compose_e2e.sh`) | **passed** locally on 2026-12-20 (with the runbook's proxy override, after the test stack was given `ACIP_AI_GATEWAY_MODE=LOCAL_ENFORCE`; it had failed at the AI step before that fix); earlier pass 2026-12-07 in 57 s: the image builds, migrations and seed run in the container, the demo tenant answers on the published port, the graph is rebuilt in the container, and the full browser test passes against it. Also a CI job. The first run of this script found two concurrency bugs (two workers projecting one tenant; a retry colliding with a re-queued message), both fixed and covered by `test_concurrent_projection_and_requeue_during_failure`. Locally the build host sits behind a TLS-inspecting proxy, so a Compose override passes the proxy CA as a build secret (runbook) |
| Licence gate | `make licenses` | **passed**: 186 packages, 181 permissive (owlrl under the W3C Software Licence, reviewed by hand), 5 weak copyleft (psycopg and psycopg-binary LGPL-3.0, certifi, hypothesis and the npm package axe-core MPL-2.0), none denied or undeclared. Based on declared metadata only |
| SBOM | `make sbom` | CycloneDX 1.5, 188 components (69 shipped, 119 build-only) including the 2 base images by digest, deterministic; the platform's own SBOM importer accepts all of it. With the OS package list of a built image (`make image-packages`) it adds those: tried locally on the base image (87 Debian packages); the list for the built image is produced in CI |
| Image scan | CI job `supply-chain` (grype 0.115.0) | runs in CI on the built image; fails on a high or critical finding that has a fix; **not run locally** |
| Image digests | `tests/test_supply_chain.py` | **passed**: every image in the Dockerfile, Compose files, CI services and Makefile is pinned by digest, one digest per image |
| Stale pins | `python scripts/check_image_digests.py` | **run locally against the registries: all 5 pins current** on the day of the run; logic for stale and unresolved tags tested with a stubbed registry. Weekly workflow `image-digests` is written but **has never run on schedule** (scheduled workflows run from the default branch only) |
| Service image scans | CI job `supply-chain` | PostgreSQL, Neo4j and collector images scanned by pinned digest, **report only**; the summariser is unit-tested on handcrafted reports; **not run locally**. First CI run (commit `c756358`, distinct findings, critical / high / of those with a fix): collector 0.115.1: 14 / 76 / 87 fixable; PostgreSQL 16: 4 / 141 / 62 fixable; Neo4j 5.26: 0 / 87 / 27 fixable. **None of these has been triaged or acted on**, and all three pins were current for their tag, so only a newer tag or an upstream rebuild changes them |
| Secret scan | CI job `supply-chain` (gitleaks 8.21.2) | runs in CI over the full history; **not run locally** |
| Backup / restore drill | `scripts/restore_drill.py` | **passed** on the test database (in the test suite) and on the 191,000-row performance database |
| Ontology self-check | `make ontology-validate` | **passed**: 50 checks (modules parse and are versioned, the example conforms, each of 32 invalid cases fails the shape it targets, 16 competency questions give the expected answers) |
| Performance baseline | `scripts/perf_baseline.py` | measured once; see [docs/performance.md](docs/performance.md) |
| Concurrent load test | `scripts/load_test.py` (`make load-test`) | run once on 2026-12-07 with 1 and 4 API processes at 1, 8 and 32 clients: 0 failed requests; the read target is missed at 32 clients with one process, and the worker falls behind sustained writes (docs/performance.md) |
| Dependency audit | `pip-audit -r requirements.lock`, `npm audit` | no known vulnerabilities (after upgrading Vite 5 → 7 to clear two development-server advisories) |

Not run locally: the secret scan (CI only). The GitHub Actions workflow now also runs
on pushes to `claude/**` branches; its result for this commit is reported in the session summary, not here.

### Release-gate tests from the specification

| ID | Scenario | Status | Where |
|---|---|---|---|
| T01 | Fresh checkout, compose starts, migrate, seed | Pass (run by hand: `make demo`, then the browser e2e against the container; not automated in CI) | `infra/`, `tests/conftest.py`, `scripts/seed_demo.py` |
| T02 | Duplicate page / event replay | Pass | `test_ingestion.py::test_t02_*` |
| T03 | Invalid JSON, stale source, partial failure | Pass | `test_ingestion.py::test_t03_*` |
| T04 | Cross-tenant asset / graph / evidence | Pass, including Neo4j: cross-tenant reads, hostile filters, and a check that every Cypher template binds the tenant | `test_isolation.py::test_t04_*` |
| T05 | Known synthetic alert sequence | Pass (burst rule version 2: sliding window, boundary-straddling bursts, late arrivals, merged episodes) | `test_detection.py::test_t05_*` |
| T06 | Version mismatch / ambiguous inventory | Pass, including 19 cases against real NVD records | `test_detection.py::test_t06_*`, `test_nvd.py::test_t06_real_cpe_applicability` |
| T07 | Risk repeatability and missing input | Pass (incl. property tests) | `test_risk_graph.py::test_t07_*` |
| T08 | Graph worker crash and replay | Pass, against Neo4j: Neo4j written but PostgreSQL rolled back; part of the projection lost; store outage with retry | `test_risk_graph.py::test_t08_*`, `test_graph_store_outage_*` |
| T09 | Injected instruction in telemetry | Pass, **against the mock provider and adversarial stub providers only** | `test_agents.py::test_t09_*` |
| T10 | Invalid agent output / provider down | Pass | `test_agents.py::test_t10_*` |
| T11 | Out of scope / OT / kill switch | Pass | `test_policy_plans.py::test_t11_*` |
| T12 | Tampered / expired / wrong-tenant approval | Pass | `test_policy_plans.py::test_t12_*` |
| T13 | Duplicate plan submission | Pass | `test_policy_plans.py::test_t13_*` |
| T14 | Dependency scenario with cycle | Pass (delivered early; spec phase P2) | `test_risk_graph.py::test_t14_*` |
| T15 | Missing / expired compliance evidence | Pass: a control with no evidence is `not assessed`; unreviewed, rejected or altered evidence is `unknown`; evidence past its validity period is `expired`. Property test: `pass` only ever results from accepted, intact, unexpired evidence. Tested on a synthetic catalog only | `test_compliance.py::test_t15_*` |
| T16 | Evidence export | Pass | `test_policy_plans.py::test_t16_*` |
| T17 | Browser workflow | Pass | `tests/e2e/flow.mjs` |
| T18 | Restore database and rebuild graph | Pass: `pg_dump` → restore into a scratch database → row counts, audit chains, tenant isolation verified, and the restored tables compared with the Neo4j projection; graph rebuild from source tested separately. Artifacts directory and point-in-time recovery not covered | `test_risk_graph.py::test_t18_*`, `scripts/restore_drill.py` |
| T19 | Role changes and revoked tokens | Pass | `test_isolation.py::test_t19_*` |
| T20 | Log and LLM payload privacy | Pass for seeded sentinels (email, password, access key, national-id pattern, bearer token) | `test_agents.py::test_t20_*` |

## 3. Deviations from the specification

| Topic | Specification | Implemented | Record |
|---|---|---|---|
| Graph store | Neo4j projection, "separate graph databases or equivalent tested isolation" | **Now as specified**: Neo4j 5.26 Community. One shared database, so isolation is the "equivalent tested" kind (fixed templates + tests), not separate databases | ADR 0002 |
| Policy | OPA/Rego | Deterministic Python engine, default deny. **Confirmed by the owner as the permanent choice** | ADR 0003 |
| Data access | SQLAlchemy (ORM implied) | SQLAlchemy Core, explicit SQL | ADR 0001 |
| Identity | Dev identity + OIDC in deployment | Dev identity only | ADR 0004 |
| Python version | 3.12+ | Developed and tested on 3.13 only | — |
| Vulnerability intelligence order | NVD / EPSS in P2 | NVD CPE applicability and EPSS delivered now, as bundled subsets | — |
| Backup role | not specified | A separate `BYPASSRLS` role is required for `pg_dump`, because forced RLS hides tenant rows from the owner | runbook |
| Extra package | — | `packages/core` added for shared db / audit / outbox / case code | — |
| Not created | `packages/sectors` | Omitted rather than left as an empty stub (P4) | — |
| Control status | "Evidence statuses: not assessed, unknown, pass, fail, exception, expired" | Implemented as a status per control, derived on every read and never stored. Obligations add `not applicable`. Evidence without a validity period cannot be linked to a control (stricter than the specification) | `packages/compliance/status.py` |
| Control catalogs | NIST CSF 2.0, SP 800-53, CIS, ISO 27001 as optional references | None bundled. The only catalog in the repository is synthetic; real catalogs are imported by the tenant | — |
| Remote push | "do not push remotely without authorization" | Work was committed and pushed to the session's designated branch `claude/nice-euler-o09tq9` only, because the build container is ephemeral. No PR, no other branch | — |
| CI triggers | not specified | Also runs on pushes to `claude/**` and on manual dispatch, so the workflow can be exercised without a pull request | — |
| Extra routes | — | `/overview`, `/services`, `/quarantine`, `/imports`, `/action-types`, `/detection-rules`, `/tools`, `/graph/nodes`, `/graph/reconcile`, `/graph/impact`, `/graph/paths`, `/graph/relies-on`, `/audit/verify`, `/admin/*`, `PATCH /incidents/{id}`, `/exports/{id}/download`, `/imports/compliance`, `/compliance/summary`, `/controls/{id}/evidence`, `/controls/{id}/exceptions`, `/control-evidence/{id}/review`, `/control-exceptions/{id}/review`, `/obligations/{id}/review`, `/exports/compliance`, `/controls/{id}/assets`, `/imports/sbom` | — |

## 4. Data sources and connectors

| Source | Status | Evidence |
|---|---|---|
| CISA KEV | `fixture-only` (bundled public snapshot, catalog version 2026.12.04, 1,814 entries, retrieved 2026-12-06, sha256 recorded in `fixtures/public/kev/SNAPSHOT.json`) | Contract test on the snapshot. The allowlisted live fetch was exercised **once, manually**, on 2026-12-06 and returned the same bytes; it is off by default and has no automated test |
| NVD CVE API 2.0 | `fixture-only`: bundled **subset of 14 real CVE records** (retrieved 2026-12-06, sha256 in `fixtures/public/nvd/SNAPSHOT.json`) providing description, CVSS and CPE applicability | Contract and matching tests on the real records; end-to-end test with KEV and EPSS. Live mode (CVEs modified in the last 7 days, paged, rate-limited, allowlisted) is implemented and tested **with a stubbed fetcher only**; it has never been run against the live API. Uses data from the NVD API but is not endorsed or certified by the NVD |
| NVD CVE files, offline (`scripts/nvd_import.py`) | `fixture-tested`, plus **one manual run on a real file**: `nvdcve-2.0-2021.json.gz` (retrieved 2026-12-07, SHA-256 of the uncompressed file equal to the one NVD publishes) loaded 22,620 records and rejected the 881 that NVD marks Rejected, in 8 s with a 93 MB peak. No NVD file is bundled, and the full set of years has not been loaded | Streaming, idempotence, never-downgrade, rollback and CLI tests on generated files built from the bundled records (`tests/test_nvd_bulk.py`) |
| FIRST EPSS | `fixture-only`: bundled scores for the same 14 CVEs, dated 2026-12-04 | Tests for ordering, re-application and range checks. No live mode: scores go stale after 48 h and the UI says so |
| Synthetic advisories | `fixture-only`, clearly labelled, `FIXTURE-ADV-` ids | Used by demo and tests. The `kev_listed` flag on `FIXTURE-ADV-0001` is a synthetic stand-in, not a CISA entry |
| Tenant inventory (JSON, CSV assets) | `fixture-only` | Tests and e2e |
| Normalized events (schema 1.0) | `fixture-only` | Tests and e2e |
| Sensor files (Suricata EVE alerts, Zeek notice.log JSON, Wazuh alerts.json) | `fixture-only`: offline parsers written from the published formats; the bundled files in `fixtures/synthetic/telemetry/` are **synthetic** | `tests/test_telemetry_parsers.py`. **No file from a real sensor has been parsed**; nothing connects to a sensor |
| SBOM (CycloneDX JSON 1.4–1.6 or SPDX JSON 2.2/2.3, per asset) | `fixture-only`: two **synthetic** SBOMs (`fixtures/synthetic/demo_web_sbom.cdx.json`, `demo_web_sbom.spdx.json`) naming real published software versions; the hashes in them are made up | Parsers, package-URL and hash validation, file digest check, hash comparison, replace-on-reimport and CVE correlation tests; e2e upload. No SBOM from a real build tool has been imported |
| Control catalog (JSON import) | `fixture-only`: one **synthetic** catalog (`fixtures/synthetic/demo_compliance.json`, 6 controls, 3 obligations) written for this repository. It is not a published standard and reproduces none | Tests and e2e. No real framework, law or contract has been imported |
| MITRE ATT&CK (Enterprise) | `fixture-only`: bundled **subset of 11 techniques** from ATT&CK v20.1 (T1078, T1110 and their sub-techniques, T1190), retrieved 2026-12-07 from the official TAXII server, sha256 in `fixtures/public/attack/SNAPSHOT.json` | Contract, idempotent-load, API, alert-context and graph tests (`tests/test_attack.py`); e2e. No live mode. Only one rule (`auth-failure-burst` → T1110) is mapped |
| MITRE D3FEND | `fixture-only`: **derived subset** of D3FEND 1.6.0, 206 technique-to-countermeasure mappings (40 countermeasures) for those 11 techniques, reduced from the public API responses, sha256 in `fixtures/public/d3fend/SNAPSHOT.json` | Same tests. No live mode. Licence terms recorded as published, not independently verified |
| MITRE ATLAS | `fixture-only`: **derived** identifier list of ATLAS 5.6.0 (16 tactics, 170 techniques and sub-techniques: id, name, tactic, parent), from the publisher's data file retrieved 2026-12-20, both hashes in `fixtures/public/atlas/SNAPSHOT.json`. The source file marks itself deprecated. | `tests/test_ai_frameworks.py`. Reference only: no descriptions, mitigations or case studies, and nothing is mapped to a technique except six proposed rule links. |
| OSV-schema advisories (matched by package URL) | `fixture-only`: bundled data is a **synthetic** fixture of 3 records (`fixtures/synthetic/osv_advisories.json`) about packages that do not exist; it is not data from osv.dev. `make osv-import` loads OSV files an operator downloaded (record, list, `.zip`, directory) | Parser, interval, matching, ownership, correction and CLI tests (`tests/test_osv.py`); demo SBOM has one fictional package that matches. **No real OSV record has been loaded** and nothing is fetched |
| ATLAS, Wazuh/Zeek/Suricata, cloud, identity providers, ticketing | `planned` | Nothing implemented as a connector. The AI reference catalog lists the sixteen ATLAS tactic identifiers only |

All 100 tools in the research catalog are in `catalog/tools.json`; 97 are `planned` (KEV, NVD and Neo4j are `fixture-tested`). Evidence classes
(A/G/I) are copied from the brief as **provisional** and were not re-audited; `source_url`, `license` and
maintenance status are left empty until verified against primary sources.

## 5. Known limitations and unresolved risks

Security
0. **The graph projection is not protected by row-level security.** In Neo4j, tenant isolation depends on
   `packages/graph/store.py` binding the tenant in every query (tested) and on the Neo4j credential staying
   secret. A defect there or a stolen credential exposes every tenant's graph. Per-tenant Neo4j databases
   need Enterprise or separate instances. The two path queries (`/graph/impact`, `/graph/paths`) cannot
   bind the tenant inside a shortest-path pattern, so they check it on every node and relationship of
   the path in a WHERE clause; a test asserts that guard is present and that another tenant gets nothing.
1. A stolen application database credential can read every tenant (RLS guards against application bugs,
   not credential theft). Sensitive deployments need per-tenant databases or credentials.
2. The audit hash chain does not stop the database owner from rewriting history. Optional anchors
   (`audit-anchor-1.0`, off by default) record each tenant's latest chain hash in a file outside the
   database so that a rewritten or shortened log is detected by `scripts/audit_anchor.py verify` or
   the Audit page. Limits: HMAC with a shared key, not a public-key signature; only as independent as
   the directory the operator mounts (tested with a local directory only); entries newer than the
   latest anchor are not covered; the end of the anchor file can be cut off unnoticed; nothing alerts
   when a check fails, someone has to run it.
3. Export signatures are HMAC with a shared key (integrity, not third-party-verifiable origin).
4. No TLS, encryption at rest, secret manager, CSP header or egress restriction. Rate limiting is per
   process. (CI audits runtime dependencies, scans for secrets, gates licences and publishes an SBOM; see 13.)
5. Redaction before model calls is pattern-based; it will miss names and free-text personal data.
6. Evidence files are written to a local directory unencrypted.

Correctness and scale
7. Real CVEs can now be matched by version, but only the **14 bundled NVD records** are loaded by
   default, so a clean result says nothing about the other CVEs. Matching auto-confirms only what it can
   decide: versions that are not dotted numbers (optionally one trailing letter), platform combinations,
   editions and update levels stay candidates. Vendor and product names must equal NVD's CPE names (or the
   component must carry a CPE); there is no alias table, so differently named products are missed.
   Accuracy on a real inventory is unmeasured.
8. `auth-failure-burst@2` reassembles an episode from failures within 24 hours either side of newly
   imported events; a continuous episode longer than that is evaluated in pieces. A sustained attack
   becomes one ever-growing alert rather than repeated ones. Alerts raised by rule version 1 (fixed
   windows) are left as they are and are not merged into version 2 episodes.
8a. SBOM components rarely carry a CPE, and without one a CVE match is at best a name-only candidate.
    A component with a package URL can now be matched against OSV-schema advisories, but only the
    synthetic fixture is bundled: until an operator loads real OSV files (`make osv-import`), ecosystem
    packages (Maven, npm, PyPI) still produce **no finding** even when vulnerable. An SBOM import with
    no findings is not a clean bill of health. Package-URL matching orders versions by the ecosystem's own rules where they are
    implemented: SemVer for npm, Cargo, Go, Hex and Pub (and any `SEMVER` range), PEP 440 for PyPI, the
    dpkg algorithm for Debian packages (`matcher-1.5`). Maven, RubyGems, NuGet, RPM and Alpine versions are
    still compared as dotted numbers only, so their pre-releases and revisions end as candidates; the
    orderings are tested against the specifications' examples, not against real advisory data;
    ecosystems without an unambiguous package URL type are skipped unless the record carries a package
    URL; `ecosystem_specific` conditions are ignored. When an OSV record lists as an alias a record
    another source has loaded (its CVE), the finding is recorded once, against that record, with the
    best of the matches; if the CVE is not loaded it stays on the OSV record, two OSV
    records for one vulnerability are not merged with each other, and a disposition an analyst set on
    the OSV-record finding does not carry over when the finding moves to the CVE. SBOM import also reads SPDX 2.2/2.3 JSON
    (packages only; tag-value, RDF, SPDX 3 and CycloneDX XML are not read; of several CPEs given for one
    package none is used). On hashes: the uploader may supply the file's SHA-256 and a file that does
    not match is refused; component hashes are checked for form (algorithm, length), stored, and
    compared with what an earlier import or another asset of the tenant recorded for the same package,
    and a difference is reported, not blocked. A component hash is **never checked against the
    artifact**, because the platform does not hold it, and a matching file digest says the file is
    unchanged, not who made it. SBOM signatures are not verified, so capability 066 (provenance checks)
    remains planned. Tested on two synthetic documents only; no SBOM produced by a real tool for SPDX
    has been imported.
8c. Product aliases are tenant statements, not verified facts: a wrong alias produces wrong findings
    (marked `alias`, confidence capped at 0.85) until it is removed. No alias list is bundled.
    Aliases are suggested from the loaded advisories (`alias-suggest-1.0`, Imports page) by four narrow
    spelling rules: same product name with a different or missing vendor, separator variants, the vendor's
    first word removed, a trailing version removed. A suggestion is never applied by itself. It cannot
    find a product whose CPE name is a different word (`httpd` / `http_server`), knows only products in
    loaded advisories (very few with the bundled subset), and has not been tried on a real inventory, so
    how many suggestions are right is unknown. After an offline NVD import, tenants see new
    matches only once re-matching has run (`--rematch` queues it for every tenant).
8b. ATT&CK and D3FEND are small bundled subsets. A technique shown on an alert is the rule author's
    mapping ("resembles"), not an observation, and a listed countermeasure is a published relationship,
    not a statement that it is deployed or sufficient. Two of the five rules are mapped, by the rule
    author and **not reviewed by anyone else**: failed sign-ins to T1110, and the known-exploited finding
    to T1190, which is an exposure and not observed behaviour (the rule does not check that the software
    is reachable; the alert says so). The drift rule is deliberately unmapped, with the reason recorded.
    A tenant can link a control to a D3FEND countermeasure it is meant to implement; a second person
    accepts the link, and the countermeasure then shows that control with its evidence-derived status.
    The link states intent: "no control linked" is not "not in place", a linked control that passes is
    not proof the countermeasure works, and no coverage figure is computed. Only the 40 countermeasures
    of the bundled subset can be linked. A scoped projection used to leave behind a technique no alert
    pointed at any more (its countermeasures kept it connected); that is fixed. Shared reference data loaded by one tenant appears in another tenant's graph only at that
    tenant's next projection; the reconcile check reports the difference until then.
9. Analyst dispositions are now kept as append-only labelled data and summarised per rule version
   (`rule-evaluation-1.0`): share judged true positive with a 95% interval, and for the burst rule what
   a higher threshold would have kept. **No real dispositions exist yet**, so false-positive rates are
   still unknown; the mechanism is tested on synthetic alerts only. It cannot measure missed activity
   (no recall), does not change any rule, and does not cover the priority formula.
9a. A candidate threshold, window or severity line for the burst rule can be replayed against the
   tenant's stored events (`rule-replay-1.0`, Alerts page or `POST /detection-rules/auth-failure-burst/replay`):
   it shows the alerts the candidate and the shipped rule would each raise from the same events, which
   current alerts would be dropped (with their judgements) and which would be new. It is read-only and
   audited. Alerts a lower threshold would add have never been judged, so their quality is unknown; only
   stored events are replayed (at most 200,000 per run, otherwise it asks for a narrower interval);
   suppressions are not replayed; only the burst rule has parameters to replay. A replayed candidate
   can be put on record as a proposal (`rule-proposal-1.0`): the server reruns the replay and stores it
   with the reasons, and a second person approves or rejects it (never the author; not once the rule
   has a newer version). **Changing the rule is still a code change**: approval is a record, nothing
   reads it, there is no per-tenant threshold, and nothing checks that a later code change matches an
   approved proposal beyond showing when the shipped settings equal it. Tested on
   synthetic events only.
10. Performance was measured once with a single client (docs/performance.md): reads are inside the
    targets at 10,000 assets / 100,000 events. Three concurrent runs on one machine (clients competing with
    the server for 4 vCPUs): one API process saturates near 75 requests/s and misses the 500 ms read
    target at 32 clients; four reach about 210 requests/s with every request type inside its target. Finding matching, risk recomputation
    and the graph projection follow the changed assets after inventory, SBOM, detection and alert
    changes (one asset: about 0.1 s instead of 2 s at 10,000 assets), and the worker nearly keeps up
    with sustained event imports. Changes to one case, plan, control, obligation or piece of evidence are
    projected for that record only (tested for equality with a whole-tenant projection, not timed at
    scale). Changes to services and identities and a control-catalogue import still project the whole
    tenant, and feed imports and alias changes still rematch it.
    Matching no longer
    reads all reference data: with a real NVD year loaded (26,700 records), 504 components matched in
    0.04 s, measured once.
11. `control_gap` comes from a confirmed drift alert (1.0) or, otherwise, from the controls scoped to
    the asset: the share of assessed controls that fail or are under an exception (`control-gap-1.0`).
    Every control counts the same; there is no weighting by relevance to the finding. Alert priorities
    do not use it. A stored score whose evidence has since expired is flagged and recomputed when the
    risk list is next read, not at the moment of expiry.
11a. Compliance (new in Phase 2): a `pass` means a second person accepted evidence that has not expired.
    It does not mean the control works; nothing tests controls automatically. Evidence held outside the
    platform (URI and hash only) cannot be re-checked for alteration. A reviewer can accept poor
    evidence: the only safeguards are that the reviewer is not the submitter and that everything is
    audited. Exceptions last at most 366 days. Applicability is whatever the reviewer records. Lists of
    controls are not paginated and each read re-hashes accepted evidence files, which is unmeasured
    beyond a few hundred controls.
12. Emergency stop currently changes only the recorded denial reason, because no external action exists.

Operations
13. CI now builds the image and runs the browser test against the Compose stack, scans the full
    history for secrets (gitleaks, pinned and checksum-verified), gates dependency licences and
    publishes an SBOM. Base images are pinned by digest everywhere (a test enforces it). CI also lists
    the operating-system packages of the built image into the SBOM and scans the image with grype
    (pinned and checksum-verified), failing on a high or critical finding that has a fix. Limits: the
    SBOM and image are unsigned; OS package licences are not read; the licence gate trusts what each
    package declares; findings without a fix, and medium or lower ones, do not fail the build and are
    only in the scan report; the application image applies Debian security updates at build time (the
    first scan failed on OpenSSL 3.5.9 in the pinned base image, which this fixed), so its OS packages
    depend on the build date; PostgreSQL, Neo4j and collector images are scanned in CI by their pinned
    digest as a report that never fails the build, and change only when someone bumps their digest
    (docs/runbook.md); a script and a weekly workflow report pins whose tag has moved, but nothing
    bumps a digest automatically, the weekly run only happens once the workflow is on the default
    branch, and a version-specific tag (the collector) never moves, so a newer release of it goes
    unnoticed; the scanners run in CI only, never locally.
13a. Retention exists as a mechanism (`retention-1.1`): a tenant administrator sets how many days to
    keep events, exports and resolved quarantine records; **no period is set by default, so nothing is
    deleted** until someone decides. `make retention` reports what is due and deletes only with
    `ARGS=--apply`; the worker runs it once a day per tenant only when the operator sets
    `ACIP_RETENTION_SCHEDULE=daily` (default off). A tenant administrator can place a **legal hold**
    with a reason: while it is on, no run deletes anything for the tenant and a demo reset is refused. Events an alert was
    built on, unresolved quarantine records, the audit log, alerts, incidents, evidence, findings and
    inventory are never deleted by it. Limits: the hold is placed and released by one person (audited, no second reviewer) and does
    not protect against deletion in the database or of backups; the daily schedule was tested by calling
    the scheduler, not by letting a worker run for a day; no redaction, nothing is removed from
    backups, export files are removed after the database commit (a crash between the two leaves an
    orphan file, never a dangling row), evidence files and import payloads have no period, and a rule
    replay only sees events that are still stored. Tested on synthetic data with back-dated rows; no
    real retention period has elapsed.
14. OpenTelemetry traces and metrics exist but are off by default and were only run against a local
    collector that prints them: no backend, dashboards, alert rules or SLOs (docs/runbook.md, Telemetry). Neo4j is a second service to operate;
    it is unmonitored beyond the readiness check, and PostgreSQL and Neo4j are only eventually consistent. The restore drill does not cover the
    artifacts directory or point-in-time recovery, and dumps are unencrypted.
15. No production sign-in exists (OIDC is planned), so the platform cannot be deployed for real use.
16. The agent path has only a deterministic template; no model has been evaluated.
17. The live NVD path has never contacted the real API from this code (one manual `curl` per CVE built
    the snapshot). Expect to tune paging and rate limits on first real use.

21. The semantic layer is a first slice. Eight draft ontology modules, written for this repository and
    tested on synthetic tenants only; not reviewed by an ontologist, not aligned with UCO, STIX, D3FEND
    or OSCAL, and the namespace is a placeholder. Twelve record kinds and ten relationships are mapped (mapping 1.2);
    events, plans, countermeasures and risk records are not. An entitlement is exported as declared, an alert and what its rule resembles as inferred; nothing is exported as observed. There
    is no reasoner and no triple store. The RDF view is rebuilt on every request, so the API refuses an
    export above 2,000 records of a kind and reports "not validated" above 20,000 triples; one
    measurement at 10,000 assets took four minutes and 1.2 GB to validate. A background job validates
    larger tenants in the worker (up to 1,000,000 triples) and stores the verdict with a content hash;
    it was tested on the small demo tenant only, has not been run at 10,000 assets since it was written,
    holds the whole graph in the worker's memory, and its verdict is not refreshed when records change.
22. Network analysis is a first slice: seven node measures and the whole-network structure, exact and
    unweighted, over declared service and asset dependencies only. Tested on hand-checked small networks
    and the demo tenant; timed once on a sparse synthetic network. Two measures and one structure section read the redundancy
    flag, as declared; the others ignore it. Dependency type and criticality are not used, no result is
    stored, and nothing feeds a score (docs/science/network-science.md).
23. The random-outage what-if takes one failure chance from the person running it and treats assets as
    independent and identical. Its interval covers sampling error only. It is not calibrated, models no
    time or recovery, and is not a forecast (docs/science/simulation.md). An asset "assumed protected" never
    fails in a run, which is the mitigation working perfectly; comparing two runs gives the difference
    between two what-ifs, not the effect of a real change.
24. The evolution programme in `docs/evolution/` covers far more than is built: milestones M2 to M9
    (telemetry adapters, simulation records, retrieval, agents beyond the mock, sector models) are
    planned only. The roadmap there says which.

## 6. Next prioritized backlog

Done in Phase 2 so far: controls, obligations, evidence states, second-person review, compliance export (T15); controls scoped to assets, with reviewed status feeding the risk score; CycloneDX SBOM import; ATT&CK and D3FEND subsets with technique ↔ countermeasure edges; offline NVD file import and tenant product aliases; analyst dispositions as labelled data with a per-rule quality summary; CI builds the image and runs the Compose demo, with secret scan, licence gate and SBOM; scoped matching and risk recomputation with a concurrent load test; declared-dependent (blast radius) and shortest dependency-path queries in Neo4j, shown in the graph explorer; OpenTelemetry traces and metrics over OTLP, off by default; scoped graph projection; a trigger-kept event counter for the overview; one trace from request to worker; impact that separates redundant dependencies and a view of what a service rests on.

Defect fixed on 2026-12-07: the API answered a write before its transaction had committed, so a client that immediately used the new object could get a 404 (seen as an intermittent browser-test failure in CI). Every route now commits before responding; `test_a_write_is_committed_before_its_response_is_sent` reproduces the old behaviour.

Done since the first pass: Compose demo run (T01), performance baseline with the two worst write paths
fixed, NVD CPE applicability and EPSS, backup/restore drill (T18), dependency audit in CI, graph projection
moved to Neo4j, sliding-window burst rule, policy-engine decision recorded.

| # | Item | Capability IDs | Why first |
|---|---|---|---|
| 1 | Import a real public-domain catalog (NIST CSF 2.0) from its official machine-readable source with provenance | 081, 082 | Compliance is tested on a synthetic catalog only |
| 2 | Run the live NVD window once with live feeds enabled; load every NVD year with the offline importer and schedule it; live EPSS | 006, 036, 040 | The importer exists and ran on one real year; coverage is still what an operator loads |
| 3 | Full ATT&CK and D3FEND offline import; an owner review of the rule-to-technique mappings | 006, 010, 096 | Subsets exist; two rules are mapped by the rule author, unreviewed; controls can be linked to countermeasures by the tenant |
| 4 | Load real OSV data (operator download or an approved fetch) and schedule it; version ordering for Maven, RubyGems, NuGet, RPM and Alpine; SBOM signature verification; checking a component hash against the artifact | 066, 067 | Package-URL matching exists and is tested on synthetic records only |
| 5 | Scope the projection for the remaining change types (incidents, plans, controls); load test from separate machines and for longer | 097, 010 | Whole-tenant projections remain for those changes; all load figures come from one shared machine |
| 6 | Collect real dispositions and act on them: an approval workflow that records a replay with the rule change it justifies; per-tenant thresholds if wanted; evaluate the priority formula | 004 | Measurement and replay exist but have no real data behind them |
| 7 | Sign the image and SBOM; publish the image; triage the first scan of the PostgreSQL, Neo4j and collector images (critical findings in two of them) and choose newer tags, the collector first; decide who acts on a stale-pin report; decide what to do with unfixed findings | 066, 067 | Images are scanned and inventoried in CI and stale pins are reported, but nothing is signed, published or bumped automatically |
| 8 | Dashboards and alert rules on a real metrics and tracing backend; database and Neo4j server metrics | — | Telemetry is emitted but nothing consumes it yet |
| 9 | Decide on per-tenant graph databases; weigh impact by dependency type and service criticality; record observed (not only declared) access if an identity source is connected | 010, 097 | Path queries use declared inventory relationships only |
| 10 | OIDC sign-in, tenant administration, asymmetric signing of exports and audit anchors, anchor storage the database host cannot rewrite and an alert when an anchor check fails, encrypted backups, artifacts restore | — | Phase 3 entry criteria |

Items that need a person rather than more code: a security review of the isolation and approval paths,
choosing a real model provider and evaluating it, whether tenants need separate graph databases, and
verifying the licences and evidence classes in the tool catalog against primary sources.
