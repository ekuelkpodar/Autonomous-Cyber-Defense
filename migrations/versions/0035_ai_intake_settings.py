"""Per-tenant setting: refuse unsigned AI event batches (owner decision of 2026-12-29).

One row per tenant. With ``require_signed_batches`` true, ``POST /ai/events/batches`` (a batch sent by a signed-in
person, unsigned) is refused for the tenant, and events enter only through ``POST /ai/events/signed-batches``. A
tenant without a row accepts both, as before.

Revision ID: 0035
Revises: 0034
"""
from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("ai_intake_settings",)


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_intake_settings (
      tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
      require_signed_batches boolean NOT NULL DEFAULT false,
      updated_by uuid,
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1)""")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_intake_settings")
