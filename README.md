# Autonomous Cybersecurity Intelligence Platform (ACIP)

A defensive, evidence-driven, multi-tenant security intelligence platform. This repository contains
**Phase 0 (discovery) and the Phase 1 vertical slice**: a working, local-first MVP that is **read-only
with respect to external infrastructure**. It needs no paid services and no model API key.

> **What this is not.** It is not a SIEM/EDR replacement, it does not certify compliance, and it has no
> ability to change any external system. Response plans are **simulations**. Everything implemented so
> far has been tested against synthetic fixtures and bundled public snapshots only; nothing here is
> validated on real tenant data or approved for production. See
> [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for exactly what works and what does not.

## What works today

Inventory import → version-aware vulnerability matching (NVD CPE applicability, CISA KEV, EPSS) →
normalized event import with quarantine →
three deterministic detection rules → deduplicated, explained alerts → incident cases with an
evidence-linked timeline → rebuildable knowledge-graph projection → explainable priority scoring →
dependency what-if simulation → a bounded mock "agent" summary with evidence citations →
policy-governed plan → simulate → independent approval → re-verification → signed evidence export.
All of it is tenant-isolated by PostgreSQL row-level security and written to a hash-chained audit log.
The graph projection lives in Neo4j, where isolation is enforced by fixed, tested query templates.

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
| `make api` / `make worker` | run API (inline worker by default) / standalone outbox worker |
| `make test` | all Python tests (needs the `acip_test` database) |
| `make test-security` | isolation, policy, approval-integrity and privacy tests |
| `make test-e2e` | browser workflow (Playwright + Chromium) |
| `make lint` | ruff + TypeScript typecheck |
| `make catalog` | regenerate the capability / tool registries and matrix |
| `make perf` | performance baseline on a generated 10k-asset / 100k-event tenant (scratch database) |
| `make restore-drill` | back up, restore into a scratch database and verify (needs a backup role) |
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
packages/agents/     agent contracts, gateway, redaction, mock provider
packages/compliance/ control and obligation catalog, evidence review, status rules, compliance export
packages/policy/     default-deny policy engine, action registry
packages/workflows/  plan -> simulate -> review -> verify
migrations/          Alembic (schema, RLS policies, roles)
fixtures/            synthetic tenant data; public KEV, NVD-subset and EPSS-subset snapshots with provenance
catalog/             100-capability registry and 100-item tool registry (generated)
schemas/             JSON Schemas and OpenAPI document (generated)
docs/                architecture, ADRs, threat model, runbook, capability matrix, source specs
tests/               unit, contract, integration, security, e2e
infra/               Dockerfile, docker-compose (local development only)
```

## Documentation

- [Architecture and implementation plan](docs/architecture.md)
- [Decision records](docs/decisions/)
- [Threat model](docs/threat-model.md)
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
observation-only: policy denies any plan against them and no approval can override that.

This product uses data from the NVD API but is not endorsed or certified by the NVD.
