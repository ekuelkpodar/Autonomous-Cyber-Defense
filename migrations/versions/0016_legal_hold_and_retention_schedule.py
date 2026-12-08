"""Legal hold and scheduling state for retention.

``legal_hold`` stops every deletion the retention job would make for the tenant, whatever its
periods say. ``last_scheduled_at`` lets several workers agree on who queues the daily run;
``last_run_at`` and ``last_run`` record what the last applied run did.

``claim_retention_due`` is the one cross-tenant entry point: it returns the tenants whose run is
due and marks them as scheduled in the same statement. It reads each tenant's row under that
tenant's own row-level-security scope, so the table keeps FORCE ROW LEVEL SECURITY.

Revision ID: 0016
Revises: 0015
"""
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""ALTER TABLE retention_settings
  ADD COLUMN legal_hold boolean NOT NULL DEFAULT false,
  ADD COLUMN legal_hold_reason text,
  ADD COLUMN legal_hold_by uuid,
  ADD COLUMN legal_hold_at timestamptz,
  ADD COLUMN last_scheduled_at timestamptz,
  ADD COLUMN last_run_at timestamptz,
  ADD COLUMN last_run jsonb,
  ADD CONSTRAINT legal_hold_has_reason CHECK (NOT legal_hold OR coalesce(length(legal_hold_reason), 0) >= 10)""")
    op.execute("""
    CREATE FUNCTION claim_retention_due(p_min_interval_seconds integer) RETURNS SETOF uuid
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
    DECLARE t uuid; hit uuid;
    BEGIN
      FOR t IN SELECT id FROM tenants ORDER BY id LOOP
        PERFORM set_config('app.tenant_id', t::text, true);
        UPDATE retention_settings SET last_scheduled_at = now()
         WHERE tenant_id = t AND NOT legal_hold
           AND (events_days IS NOT NULL OR exports_days IS NOT NULL OR quarantine_resolved_days IS NOT NULL)
           AND (last_scheduled_at IS NULL
                OR last_scheduled_at < now() - make_interval(secs => p_min_interval_seconds))
         RETURNING tenant_id INTO hit;
        IF FOUND THEN RETURN NEXT hit; END IF;
      END LOOP;
      PERFORM set_config('app.tenant_id', '', true);
      RETURN;
    END $$;""")
    op.execute("REVOKE ALL ON FUNCTION claim_retention_due(integer) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION claim_retention_due(integer) TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS claim_retention_due(integer)")
    op.execute("""ALTER TABLE retention_settings DROP CONSTRAINT IF EXISTS legal_hold_has_reason,
  DROP COLUMN IF EXISTS legal_hold, DROP COLUMN IF EXISTS legal_hold_reason, DROP COLUMN IF EXISTS legal_hold_by,
  DROP COLUMN IF EXISTS legal_hold_at, DROP COLUMN IF EXISTS last_scheduled_at, DROP COLUMN IF EXISTS last_run_at,
  DROP COLUMN IF EXISTS last_run""")
