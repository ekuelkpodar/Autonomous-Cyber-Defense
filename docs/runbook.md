# Runbook (local development and demo)

This runbook covers the MVP only. There is no production deployment procedure because the platform is
not ready for production (see IMPLEMENTATION_STATUS.md).

## Services and ports

| Service | Address | Notes |
|---|---|---|
| API + web console | `127.0.0.1:8000` | `/api/v1`, OpenAPI at `/api/v1/docs` |
| Vite dev server (optional) | `127.0.0.1:5173` | `cd apps/web && npm run dev`; proxies `/api` to 8000 |
| PostgreSQL | `localhost:5432` (local) or private Compose network (not published) | databases `acip`, `acip_test` |

## Environment variables

See `.env.example`. Secrets are never committed. `ACIP_DATABASE_URL` is the non-owner application role;
`ACIP_DATABASE_ADMIN_URL` is the owner role, used only by migrations, tenant provisioning and demo reset.

## Health

- `GET /api/v1/health/live`: process is up.
- `GET /api/v1/health/ready`: database reachable and schema migrated (503 otherwise).
- `GET /api/v1/overview` (authenticated): `outbox_backlog`, `outbox_dead`, quarantine count and dataset
  freshness for the tenant.
- `GET /api/v1/graph/reconcile`: projection versus source consistency.
- `GET /api/v1/audit/verify` (auditor/admin): audit hash chain check.

## Migrations

```bash
make migrate                                  # upgrade to head
.venv/bin/python -m alembic downgrade -1      # roll back one revision (destroys that revision's data)
.venv/bin/python -m alembic current
```

The initial migration creates the `acip_app` role using `ACIP_APP_DB_PASSWORD`, so the owner role needs
`CREATEROLE` (or be a superuser). Take a `pg_dump` before any migration on data you care about.

## Demo walkthrough

1. `make seed-demo`, `make api`, open http://127.0.0.1:8000.
2. Sign in as `analyst@demo-a.example`. Overview shows 3 assets, 8 events, 1 open finding, 3 alerts.
3. Alert triage: open each alert to see the reasons and linked events.
4. Graph explorer: start from "Demo web server 01" to see asset → finding → advisory → service.
5. Select the alerts, open an incident, run the evidence-backed summary, add a note, export the bundle.
6. Draft a response plan with `isolate_endpoint`: policy denies it. Draft `recommend_isolation_review`,
   validate, simulate.
7. Sign in as `approver@demo-a.example`, open the plan, approve: state becomes VERIFIED SIMULATION.
8. Sign in as `auditor@demo-a.example`: Audit shows every step and the chain verification.
9. Sign in as `analyst@demo-b.example`: none of tenant A's data is visible. Drafting any isolation plan
   against the PLC there is denied (`safety_observation_only`).
10. Verify the export: `.venv/bin/python scripts/verify_export.py <bundle.zip> --key <ACIP_EXPORT_SIGNING_KEY>`.
11. `make reset-demo` wipes and re-seeds only tenants flagged `is_demo`.

## Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| `health/ready` 503, `schema: not migrated` | Migrations not applied | `make migrate` |
| Login returns "Unknown identity" | Demo tenants not seeded, or wrong database | `make seed-demo`; check `ACIP_DATABASE_URL` |
| Imports succeed but no alerts / empty graph | Worker not running | Set `ACIP_INLINE_WORKER=true` or run `make worker`; check `outbox_backlog` |
| `outbox_dead` > 0 | A handler failed 5 times | Inspect `outbox.last_error`; fix the cause; set the row back to `pending` |
| Events land in quarantine | Unknown asset, wrong payload tenant, or schema error | See the reason on the Imports page; import inventory first |
| Feed shows `stale` | Snapshot older than the freshness SLO | Expected for the bundled KEV snapshot after 72 h; a stale feed is not "no findings" |
| API refuses to start in production | Development defaults detected | Set real secrets, disable dev auth (and note: no production login exists yet) |
| psql as owner shows zero rows | Forced RLS applies to the owner too | `SELECT set_config('app.tenant_id', '<tenant uuid>', false);` first |

## Recovery

- **Rebuild the graph projection**: delete a tenant's `graph_nodes` / `graph_edges` rows and enqueue or
  call `project_tenant`; `reconcile` must report `consistent: true`. Covered by
  `test_t18_graph_can_be_rebuilt_from_source_tables`.
- **Database backup / restore**: use `pg_dump` / `pg_restore` of the `acip` database plus a copy of
  `ACIP_ARTIFACTS_DIR`. **This has not been exercised or tested**; a restore drill is Phase 3 work.
- **Rollback of a release**: redeploy the previous image; migrations are reversible one revision at a
  time but downgrade drops data introduced by that revision.

## Not covered yet

Production deployment, TLS, secret management, monitoring and alerting, capacity planning, retention and
deletion jobs, on-call procedures.
