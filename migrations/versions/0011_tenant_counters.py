"""Keep the number of events per tenant in a counter, and index events by ingestion time.

The overview counted every event of the tenant and scanned for the latest ingestion time on each
request, so its cost grew with the events table. The counter is maintained by statement-level
triggers on events, in the same transaction as the insert or delete, so it is exact.

Revision ID: 0011
Revises: 0010
"""
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE tenant_counters (
  tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
  events bigint NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("ALTER TABLE tenant_counters ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_counters FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON tenant_counters USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON tenant_counters TO {APP_ROLE}")
    op.execute("""
    CREATE FUNCTION count_events_inserted() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      INSERT INTO tenant_counters (tenant_id, events)
      SELECT tenant_id, count(*) FROM added GROUP BY tenant_id
      ON CONFLICT (tenant_id) DO UPDATE
        SET events = tenant_counters.events + EXCLUDED.events, updated_at = now();
      RETURN NULL;
    END $$;""")
    op.execute("""
    CREATE FUNCTION count_events_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      UPDATE tenant_counters c SET events = c.events - d.n, updated_at = now()
      FROM (SELECT tenant_id, count(*) AS n FROM removed GROUP BY tenant_id) d
      WHERE c.tenant_id = d.tenant_id;
      RETURN NULL;
    END $$;""")
    op.execute("CREATE TRIGGER events_count_ins AFTER INSERT ON events REFERENCING NEW TABLE AS added "
               "FOR EACH STATEMENT EXECUTE FUNCTION count_events_inserted()")
    op.execute("CREATE TRIGGER events_count_del AFTER DELETE ON events REFERENCING OLD TABLE AS removed "
               "FOR EACH STATEMENT EXECUTE FUNCTION count_events_deleted()")
    # Existing events. The migration runs as the table owner, which forced row-level security also
    # filters (it would read no events and write no counters), so lift it for this one statement.
    # DDL is transactional: if anything fails, the tables stay forced.
    for table in ("events", "tenant_counters"):
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
    op.execute("INSERT INTO tenant_counters (tenant_id, events) SELECT tenant_id, count(*) FROM events GROUP BY tenant_id")
    for table in ("events", "tenant_counters"):
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute("CREATE INDEX events_tenant_ingested_at ON events (tenant_id, ingested_at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events_tenant_ingested_at")
    op.execute("DROP TRIGGER IF EXISTS events_count_ins ON events")
    op.execute("DROP TRIGGER IF EXISTS events_count_del ON events")
    op.execute("DROP FUNCTION IF EXISTS count_events_inserted()")
    op.execute("DROP FUNCTION IF EXISTS count_events_deleted()")
    op.execute("DROP TABLE IF EXISTS tenant_counters CASCADE")
