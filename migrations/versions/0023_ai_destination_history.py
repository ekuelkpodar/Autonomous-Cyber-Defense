"""History of an AI destination's approval state.

A rule that judges an observed destination needs the state that stood when the event happened, not today's.
Each row says: from this moment (the moment this platform recorded it) the destination had this status and
limit. Append-only for the application role. Existing destinations get one row dated at their last update,
which is the earliest moment their present state is known to have stood.

Revision ID: 0023
Revises: 0022
"""
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_destination_revisions (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      destination_id uuid NOT NULL REFERENCES ai_destinations(id) ON DELETE CASCADE,
      external_id text NOT NULL,
      status text NOT NULL CHECK (status IN ('approved','reviewable','unapproved')),
      max_classification text NOT NULL CHECK (max_classification IN ('public','internal','restricted')),
      effective_from timestamptz NOT NULL DEFAULT clock_timestamp(),
      changed_by uuid)""")
    op.execute("ALTER TABLE ai_destination_revisions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_destination_revisions FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON ai_destination_revisions USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON ai_destination_revisions TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_destination_revisions_destination_id ON ai_destination_revisions (destination_id, effective_from)")
    op.execute("CREATE INDEX ai_destination_revisions_ref ON ai_destination_revisions (tenant_id, external_id, effective_from)")
    op.execute("""INSERT INTO ai_destination_revisions (tenant_id, destination_id, external_id, status, max_classification, effective_from)
                  SELECT tenant_id, id, external_id, status, max_classification, updated_at FROM ai_destinations""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_destination_revisions")
