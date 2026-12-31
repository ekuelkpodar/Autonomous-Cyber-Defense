# Autonomous Cybersecurity Intelligence Platform (ACIP)

A defensive, evidence-driven, multi-tenant security intelligence platform. It reads the records you give
it (inventory, software, events), points out what matches a known problem, and helps you investigate and
plan a response. It is a working, local-first MVP that is **read-only with respect to external
infrastructure**, and it needs no paid services and no model API key.

> **What this is not.** It is not a SIEM/EDR replacement, it does not certify compliance, and it has no
> ability to change any external system. Response plans are **simulations**. Everything implemented so
> far has been tested against synthetic fixtures and bundled public snapshots only; nothing here is
> validated on real tenant data or approved for production. Of the 100 capability areas in the
> specification, 33 are `fixture-only` and 67 are `planned`. See
> [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for exactly what works and what does not.

## A look at the console

All screenshots show the seeded demo tenant. Its data is **synthetic**, and the console labels it so.

**Start here.** The first page explains what the console is for, the five steps of the work, how to read
the labels, and what the console will not do.

![Start here page: purpose, the five steps of the workflow, a legend of labels and the limits of the console](docs/images/console-start-here.png)

**Overview.** Counts of what is on file, each linking to its list, and how fresh the reference data is.

![Overview page with counts of assets, findings, alerts, incidents and events, and reference data freshness](docs/images/console-overview.png)

**Alert triage.** Alerts come from fixed, documented rules, each with the reasons it fired. Rule quality
is reported with its sample size and is never acted on automatically.

![Alert triage page with three alerts, rule quality from analyst judgements, replay of a candidate threshold, and the destination rule shown as not configured for this tenant](docs/images/console-alerts.png)

**Graph explorer.** The neighbourhood of one record, which services declare a dependency on it, and what
it rests on. Dashed relationships are inferred by a rule; solid ones come from imported data.

![Graph explorer showing an asset, its services, alerts, controls and events, and a table of declared dependents](docs/images/console-graph.png)

**Controls and obligations.** A status describes the evidence on file, reviewed by a second person. The
bundled catalog is a synthetic demonstration, not a published standard.

![Controls and obligations page with a summary by status and the list of controls](docs/images/console-controls.png)

The navigation follows the same order as the work:

| Group | Pages | What you do there |
|---|---|---|
| Monitor | Overview, Alert triage, Exposure queue | See what needs attention |
| Investigate | Incidents, Assets, Event search, Graph explorer, Dependency network, Ask your records | Find out what happened and what it touches |
| Decide | Risk and simulation, Plans and approval | Compare priorities, run a what-if, draft a plan and have a second person approve it |
| Assure | Controls and obligations, Evidence, Audit | Show the evidence behind a statement |
| Data | Imports, Connectors, Ontology explorer | Bring records in and see how they are described |
| Platform | Capability registry, Settings | Check the real status of each area; tenant settings |

## What works today

- **Records in.** Inventory, CycloneDX and SPDX software bills of materials, normalized events and
  operator-exported sensor files. Input that cannot be used is quarantined with its reason.
- **Matching.** Version-aware vulnerability matching against bundled subsets of NVD, CISA KEV and EPSS,
  and OSV-schema advisories from operator-supplied files.
- **Detection.** Five deterministic rules, deduplicated and explained alerts, analyst judgements, and a
  read-only replay of stored events against a candidate threshold. One rule reports a sensor record that
  names an outside address not on the tenant's list; it raises nothing until a tenant administrator has
  stored the tenant's internal ranges, and a sensor record is not a connection log.
- **Investigation.** Incident cases with an evidence-linked timeline, a rebuildable knowledge graph,
  declared-dependency paths, and answers to questions that cite the records they come from (mock
  provider; a claim without a checked citation is withheld).
- **Decisions.** Explainable priority scoring, seeded outage what-ifs stored with their assumptions, and
  a plan that is checked by policy, simulated, approved by a different person and re-verified. Nothing
  is ever carried out.
- **AI agent governance (first slice, synthetic).** An inventory of agents, pinned tools and delegations;
  a deterministic decision on each proposed agent action with its reason and policy version; a run timeline
  that separates what was requested, decided and reported, and states what is not known. It observes by
  default and can only ever drive a bundled demo tool. A collector or an agent runtime can sign what it sends
  with a registered Ed25519 key (the service holds public keys only); a signature shows which key signed, not
  that the content is true. See [docs/ai-governance.md](docs/ai-governance.md).
- **AI defense: local containment and coverage (synthetic).** An agent, one of its delegations, or one tool for one
  agent can be paused locally for a bounded lease, or the agent's requests held for a second person's review: evidence from a denied request, a stored what-if, authorization by a second person,
  release, and verification by someone who did not apply it. The pause is enforced only by this service's own
  decisions; an agent that does not send its requests here is not constrained, and nothing outside the application
  is touched. An incident shows where its response stands and cannot be closed over an unfinished containment. A
  registry of 80 AI risk categories shows, per dimension and against its denominator, what is tested on fixtures and
  what is not addressed at all (most of it). See [docs/ai-defense/](docs/ai-defense/README.md).
- **Assurance.** Controls and obligations with reviewed evidence, signed evidence export, a hash-chained
  audit log, and a draft ontology with an RDF view and shape validation.

All of it is tenant-isolated by PostgreSQL row-level security. The graph projection lives in Neo4j, where
isolation is enforced by fixed, tested query templates.

## Quick start (local PostgreSQL: the verified path)

Prerequisites: Python 3.12+, Node 20.19+ (or 22.12+), PostgreSQL 16 reachable on `localhost:5432`, and
Neo4j 5.26 on `localhost:7687` (`make neo4j` starts one in Docker).

```bash
# one-time: an owner role and two databases (dev credentials; change for anything shared)
psql -U postgres -c "CREATE ROLE acip_owner LOGIN CREATEROLE PASSWORD 'acip_owner_dev'" \
                 -c "CREATE DATABASE acip OWNER acip_owner" -c "CREATE DATABASE acip_test OWNER acip_owner"

make neo4j         # graph projection store (Docker); skip if you already run Neo4j 5.26
make bootstrap     # venv, locked deps, web build, .env from .env.example
make migrate       # schema + row-level security + non-owner app role
make seed-demo     # two isolated synthetic tenants
make api           # http://127.0.0.1:8000  (API under /api/v1, docs at /api/v1/docs)
```

Sign in with a seeded development identity: tenant `demo-a`, email `analyst@demo-a.example`
(also `approver@`, `admin@`, `auditor@`, `viewer@`; tenant `demo-b` likewise). There is no password:
development login is refused when `ACIP_ENV=production`.
Then open **Start here** in the navigation for a guided tour of the console.

## Quick start (Docker Compose)

```bash
make demo          # build, start db + api, migrate, seed; then open http://localhost:8000
make down
```

`make demo` was run end to end (build, migrate, seed, browser workflow against the container) on
2026-12-06. Behind a TLS-inspecting proxy the image build needs the proxy's CA as a build secret; see
the [runbook](docs/runbook.md#building-behind-a-tls-inspecting-proxy).

## Commands

| Command | Purpose |
|---|---|
| `make bootstrap` | venv, locked dependencies, web build, `.env` |
| `make up` / `make down` | start / stop the Compose stack |
| `make migrate` | apply migrations (owner role) |
| `make seed-demo` / `make reset-demo` | seed / wipe-and-reseed the demo tenants only |
| `make demo-ai` | add the synthetic freight-agent scenario as tenants `freight-a` and `freight-b` (adds only) |
| `make api` / `make worker` | run API (inline worker by default) / standalone outbox worker |
| `make test` | all Python tests (needs the `acip_test` database) |
| `make test-security` | isolation, policy, approval-integrity and privacy tests |
| `make test-e2e` | browser workflow (Playwright + Chromium) |
| `make lint` | ruff + TypeScript typecheck |
| `make catalog` | regenerate the capability / tool registries and matrix |
| `make perf` | performance baseline on a generated 10k-asset / 100k-event tenant (scratch database) |
| `make restore-drill` | back up, restore into a scratch database and verify (needs a backup role) |
| `make ontology-validate` | check the ontology files, shapes, examples and competency questions (no database needed) |
| `make demo-test` | build the image, start Compose, seed, run the browser test against the container |
| `make licenses` / `make sbom` | dependency licence gate / CycloneDX SBOM of the platform itself |
| `make neo4j` / `make graph-rebuild` | start a local Neo4j / rebuild every tenant's graph projection from PostgreSQL |

## Repository map

```text
apps/api/            FastAPI app: routes, auth, request context, settings
apps/web/            React + Vite + TypeScript console (Cytoscape graph explorer)
workers/             leased outbox worker (detection, risk, graph projection)
packages/core/       db/RLS helpers, audit chain, outbox, cases, evidence export, provisioning
packages/domain/     typed contracts, plan state machine
packages/connectors/ connector contract, KEV / NVD / EPSS / ATT&CK / D3FEND / synthetic feeds, offline NVD file import, CPE parsing, CycloneDX and SPDX SBOM parsing, allowlisted fetch, ingestion
packages/detection/  deterministic rules, version-aware matcher, detection engine
packages/graph/      Neo4j store (fixed Cypher templates), projection, bounded queries
packages/risk/       priority scoring, dependency scenario simulation
packages/agents/     agent contracts, gateway, redaction, mock provider, retrieval with checked citations
packages/network_science/ exact, declared measures over the dependency snapshot
packages/simulation/ seeded outage what-ifs and ranking of protection assumptions
packages/semantic/   RDF view of a tenant's records, mapping, shape validation
ontologies/          draft ontology modules, shapes, examples, competency questions
packages/compliance/ control and obligation catalog, evidence review, status rules, compliance export
packages/policy/     default-deny policy engine, action registry
packages/workflows/  plan -> simulate -> review -> verify
migrations/          Alembic (schema, RLS policies, roles)
fixtures/            synthetic tenant data; public KEV, NVD-subset and EPSS-subset snapshots with provenance
catalog/             100-capability registry and 100-item tool registry (generated)
schemas/             JSON Schemas and OpenAPI document (generated)
docs/                architecture, ADRs, threat model, runbook, capability matrix, source specs, console screenshots
tests/               unit, contract, integration, security, e2e
infra/               Dockerfile, docker-compose (local development only)
```

## Documentation

- [Architecture and implementation plan](docs/architecture.md)
- [Decision records](docs/decisions/)
- [Threat model](docs/threat-model.md)
- [AI agent governance: modes, policy table, demo, limits](docs/ai-governance.md)
- [AI defense: containment, autonomy table, risk coverage, framework versions, limits](docs/ai-defense/README.md)
- [Runbook](docs/runbook.md)
- [Performance baseline](docs/performance.md)
- [Capability matrix](docs/capability-matrix.md) (all 100 areas, with real status)
- [Implementation status, test results, risks and backlog](IMPLEMENTATION_STATUS.md)
- Source specifications: [platform spec](docs/spec/platform-implementation-spec.md),
  [intelligence brief and tool catalog](docs/spec/intelligence-brief-and-tool-catalog.md)

## Scope boundary

Only authorized tenant data and approved fixtures are processed. The platform contains no exploitation,
credential harvesting, evasion, scanning of third-party systems, or write-capable infrastructure
connector, and none will be added without a separate safety review. OT and safety-critical assets are
observation-only: policy denies every plan that would change or simulate isolating or pausing one, and no approval can
override that. Two internal records may still name such an asset: a patch review task and a request to the owner to
review account activity. Neither touches the asset.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
