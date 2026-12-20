"""AI inventory snapshots a person chose to retain, and what-if runs over them.

A snapshot is the declared AI inventory at one moment: identifiers, states and limits, no purpose text and no
event, decision, prompt or document. Nothing takes one automatically. Both tables are append-only.

Revision ID: 0025
Revises: 0024
"""
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

HEAD = """
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,"""

TABLES = {
    "ai_snapshots": """
  label text NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
  snapshot_version text NOT NULL,
  digest text NOT NULL CHECK (length(digest) = 64),
  content jsonb NOT NULL,
  counts jsonb NOT NULL,
  taken_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  taken_by uuid,
  UNIQUE (tenant_id, label)""",
    "ai_simulations": """
  snapshot_id uuid REFERENCES ai_snapshots(id),
  snapshot_version text NOT NULL,
  snapshot_digest text NOT NULL CHECK (length(snapshot_digest) = 64),
  model_version text NOT NULL,
  scenario jsonb NOT NULL,
  evaluated_at timestamptz NOT NULL,
  result jsonb NOT NULL,
  requested_by uuid""",
}


def upgrade() -> None:
    for name, cols in TABLES.items():
        op.execute(f"CREATE TABLE {name} ({HEAD}{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {name} TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_simulations_snapshot_id ON ai_simulations (snapshot_id)")
    op.execute("CREATE INDEX ai_snapshots_taken ON ai_snapshots (tenant_id, taken_at DESC, id DESC)")
    op.execute("CREATE INDEX ai_simulations_created ON ai_simulations (tenant_id, created_at DESC, id DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_simulations CASCADE")
    op.execute("DROP TABLE IF EXISTS ai_snapshots CASCADE")
