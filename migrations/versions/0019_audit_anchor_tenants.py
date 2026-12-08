"""Tenant list for the audit anchor job.

The worker writes each tenant's latest audit chain hash to a file outside the database. To do that
for every tenant it needs their ids, which the application role cannot list under row-level
security. ``audit_anchor_tenants`` returns ids only; the chain itself is then read inside each
tenant's own scope. No table is added: an anchor that lived in the database would prove nothing.

Revision ID: 0019
Revises: 0018
"""
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""
    CREATE FUNCTION audit_anchor_tenants() RETURNS SETOF uuid
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
      SELECT id FROM tenants ORDER BY id $$;""")
    op.execute("REVOKE ALL ON FUNCTION audit_anchor_tenants() FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION audit_anchor_tenants() TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS audit_anchor_tenants()")
