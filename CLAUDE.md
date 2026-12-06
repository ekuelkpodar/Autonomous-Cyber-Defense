# Working notes for Claude Code

- Source of truth for scope: `docs/spec/`. Status of everything: `IMPLEMENTATION_STATUS.md`.
- Hard boundary: defensive and read-only. No external-write connector, no execution states, no offensive
  capability. R3/R4 actions exist in the registry only so denial can be tested.
- PostgreSQL is canonical. Tenant access goes through `packages.core.db.tenant_conn` (sets `app.tenant_id`
  for RLS). Never query tenant tables through the owner connection in request paths.
- Every new tenant table: add to `TENANT_TABLES` in a new migration (RLS + grants are applied there) and
  to `TENANT_DATA_TABLES` in `packages/core/provision.py`; extend `tests/test_isolation.py`.
- Never label a capability implemented without a test. Update `catalog/capability_status.yaml`, then
  `make catalog`.
- Checks before committing: `make lint && make test && make test-e2e`.
- Local test DB: `acip_test` on localhost (owner `acip_owner`). Start PostgreSQL with
  `service postgresql start` in cloud containers.
