"""Per-tenant settings of the rule ``unlisted-destination`` (owner decision of 2026-12-22 on D-10).

One row per tenant: the address ranges the tenant calls internal and the destinations it allows. Both are lists of
networks in CIDR form, at most 50 each. A tenant without a row, or with no internal range, has not configured the
rule and the rule raises nothing for it.

Revision ID: 0032
Revises: 0031
"""
from alembic import op

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("destination_rule_settings",)


def upgrade() -> None:
    op.execute("""CREATE TABLE destination_rule_settings (
      tenant_id uuid PRIMARY KEY REFERENCES tenants(id),
      internal_ranges jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(internal_ranges) = 'array' AND jsonb_array_length(internal_ranges) <= 50),
      allowed_destinations jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(allowed_destinations) = 'array' AND jsonb_array_length(allowed_destinations) <= 50),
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
    op.execute("DROP TABLE IF EXISTS destination_rule_settings")
