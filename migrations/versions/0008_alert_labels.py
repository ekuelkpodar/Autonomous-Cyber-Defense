"""Analyst dispositions kept as append-only labelled data, with the alert's measured features at
the time of labelling, so rule quality can be estimated later even if the alert changes."""
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE alert_labels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  alert_id uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  rule_id text NOT NULL,
  rule_version text NOT NULL,
  disposition text NOT NULL CHECK (disposition IN ('true_positive','false_positive','benign')),
  note text,
  labelled_by uuid NOT NULL,
  features jsonb NOT NULL DEFAULT '{}'::jsonb)""")
    op.execute("ALTER TABLE alert_labels ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE alert_labels FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON alert_labels USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    # Append-only for the application: a changed judgement is a new row, never an edit.
    op.execute(f"GRANT SELECT, INSERT ON alert_labels TO {APP_ROLE}")
    op.execute("CREATE INDEX ON alert_labels (tenant_id, alert_id, created_at DESC)")
    op.execute("CREATE INDEX ON alert_labels (tenant_id, rule_id, rule_version)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS alert_labels CASCADE")
