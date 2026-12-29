# AI defense expansion: baseline

Written 2026-12-29, before the first change made under the directive "Autonomous AI Cybersecurity Intelligence,
Defense and Resilience Platform". Earlier history is in `docs/evolution/progress.md` and is not repeated here.

## Commit and checks at the baseline

| | |
|---|---|
| Commit | `54d79d5` on `claude/nice-euler-o09tq9` |
| Migration head | 0036 |
| `make test` | 530 passed, 0 failed, 0 skipped (PostgreSQL 16 and Neo4j 5.26 running) |
| `make test-security` | 113 passed (417 deselected) |
| `make test-e2e` | passed |
| `make lint`, console build | clean |

No test failed before the changes.

## What existed, by directive section

"Exists" means working code with tests. "Partial" names what is missing. Nothing here is independently validated or
operationally approved; every AI record in tests and demos is synthetic.

| Directive section | State at baseline | Where |
|---|---|---|
| 6.1 ATLAS | Partial: identifiers, names, tactic membership of ATLAS 5.6.0 read from a bundled derived file with a digest. No mitigations, case studies, descriptions, version comparison or import history | `packages/aigov/frameworks.py`, `fixtures/public/atlas` |
| 6.2 D3FEND | Partial: countermeasure mappings for the 11 bundled ATT&CK ids (D3FEND 1.6.0). No tactic browser, no ontology import | `fixtures/public/d3fend`, `packages/connectors/feeds.py` |
| 6.3 other frameworks | Partial: ATT&CK subset, NVD/EPSS/KEV subsets, OWASP and NIST identifiers and titles; rule links stay `proposed` until a person reviews | `packages/aigov/frameworks.py` |
| 6.4 synchronization | Missing as a workflow: files are bundled, not imported with history, rollback or quarantine | |
| 7 knowledge graph | Partial: agents, tools, destinations, delegations, components, documents, cloud resources; declared and "requested" edges; RDF view with assertion kinds and SHACL | `packages/graph`, `packages/semantic`, `ontologies/` |
| 8 domain registry (20 domains, 80 categories) | Missing | |
| 9 coverage engine | Missing. A 100-capability registry with maturity exists for the platform, not for AI risk categories | `catalog/capability_status.yaml` |
| 10 AI inventory | Exists for agents, tools, destinations, resources, delegations, documents, memory records, components (CycloneDX ML-BOM, SPDX 3 AI), cloud listings. No datasets, pipelines, endpoints, GPUs | `packages/aigov` |
| 11 event contract | Exists: `ai.event.v1`, idempotent batches, quarantine, signed machine batches, clock and ordering reported. No retention on `ai_` tables | `packages/aigov/service.py`, `machine.py` |
| 12 detection | Partial: deterministic rules on decisions (AI-02..AI-11, shadow) and AI-01 alerting; baselines read-only. No statistical or graph detector raises anything | `packages/aigov/rules.py`, `observed.py`, `baselines.py` |
| 13 prevention | Exists locally: pure `decide()` over server-resolved facts; identity, tool version, delegation, classification, destination, call budget; modes OBSERVE, SHADOW, LOCAL_ENFORCE. No token, cost or time budgets | `packages/aigov/decide.py` |
| 14 retrieval | Partial: document records, per-agent allow list, two-phase check, revocation history. No vector index, no staged index replacement | `packages/aigov/datasec.py` |
| 15 memory | Partial: proposals reviewed by a second person, append-only history, rollback. No working/session/shared separation | `packages/aigov/datasec.py` |
| 16 supply chain | Partial: components with declared digests and approval, ML-BOM and SPDX 3 AI readers. No provenance statements | `packages/aigov/supply.py` |
| 17 to 19 network science | Partial: exact measures on the asset dependency snapshot (centrality, communities, redundancy, cascades). Not on AI layers; no spectral, symmetry or temporal comparison | `packages/network_science` |
| 20 risk | Partial: versioned priority heuristic for findings; not for AI | `packages/risk` |
| 21 digital twin | Partial: seeded what-ifs on the dependency snapshot; AI what-if for 5 scenario kinds with unknowns stated | `packages/simulation`, `packages/aigov/whatif.py` |
| 22 autonomy levels | Missing as a framework. In effect the platform ran at A0 to A3 locally | |
| 23 incidents | Partial: incidents, timeline, evidence, export; states `open/investigating/contained/closed`-style, not the directive's machine | `packages/core/cases.py` |
| 24 containment and recovery | **Missing.** The repository's boundary said "no execution states" | |
| 25 AEGIS-T2A | Partial: an inert proposal export (contract 0.2) and five proposed integration contracts. The AEGIS-T2A repository is not in this session's access scope and was not read | `packages/aigov/integrations.py` |
| 26 specialists | Partial: a registry with tested read-only handlers; unavailable ones are marked so. Not 40 | `packages/aigov/specialists.py` |
| 27 machine learning | Missing by design so far: rule evaluation with labels, sample size and interval only | `packages/detection` |
| 28 console | Exists for the capabilities above: AI activity with 12 views | `apps/web/src/pages7.tsx` |
| 30 storage | Exists: 36 migrations, FORCE row-level security on every tenant table, isolation test | `migrations/`, `tests/test_isolation.py` |
| 31 observability | Exists: allow-listed telemetry, health, restore drill | `packages/core/telemetry.py` |
| 32 tests | Exists: unit, integration, security subset, one browser run. No property-based suite, no AI-scale benchmark beyond `make perf-ai`, `make perf-ai-intake` | `tests/` |

## Boundaries that stand

Read-only towards everything outside the application; no connector that writes; deterministic policy outside any
model; PostgreSQL canonical with row-level security; Neo4j a rebuildable projection; no fetch of feeds at run time;
synthetic data labelled. The working rules in `CLAUDE.md` remain in force.

## What the directive changes, and what had to be decided

See `ai-defense-decisions.md`. The one boundary change is local containment (section 24): the directive is taken as
the owner's decision to allow a reversible action whose whole effect is inside this application.

## Dependencies outside this session

- The related repositories (AEGIS-T2A, Network-Dynamics-Engine, ComplexityScience, Critical-Infrastructure-Intelligence,
  Regulatory-Intelligence-Knowledge-Graph) are outside this session's repository access. None was read or changed.
- No network fetch of framework data was made for this baseline; the bundled snapshots are the ones described above.
