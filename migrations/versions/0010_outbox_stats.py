"""Aggregate outbox statistics for metrics.

The outbox is a tenant table under row-level security, so the application role cannot count
across tenants. This function returns counts per topic and status only: no tenant, no payload.

Revision ID: 0010
Revises: 0009
"""
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""
    CREATE FUNCTION outbox_stats()
    RETURNS TABLE (topic text, status text, messages bigint, oldest_age_seconds double precision)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
      SELECT o.topic, o.status, count(*), extract(epoch FROM now() - min(o.created_at))::double precision
      FROM outbox o WHERE o.status IN ('pending', 'processing', 'dead')
      GROUP BY o.topic, o.status $$;""")
    op.execute("REVOKE ALL ON FUNCTION outbox_stats() FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION outbox_stats() TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS outbox_stats()")
