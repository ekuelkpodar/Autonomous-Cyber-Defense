"""A tenant's statement that one of its controls is meant to implement a D3FEND countermeasure.

The link is a claim by a person, reviewed by a second person. It says what the control is for; it
does not say the countermeasure is in place. Whether the control is met stays what it always was:
a status derived from reviewed evidence on every read.

Revision ID: 0018
Revises: 0017
"""
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE control_countermeasures (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  control_id uuid NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  countermeasure_id uuid NOT NULL REFERENCES countermeasures(id),
  note text,
  review_status text NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'accepted', 'rejected', 'withdrawn')),
  submitted_by uuid NOT NULL,
  reviewed_by uuid,
  reviewed_at timestamptz,
  review_comment text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  CHECK (reviewed_by IS NULL OR reviewed_by <> submitted_by))""")
    # One live link per control and countermeasure; a rejected or withdrawn one can be proposed again.
    op.execute("CREATE UNIQUE INDEX control_countermeasures_live ON control_countermeasures "
               "(tenant_id, control_id, countermeasure_id) WHERE review_status IN ('pending', 'accepted')")
    op.execute("CREATE INDEX fk_control_countermeasures_control_id ON control_countermeasures (control_id)")
    op.execute("CREATE INDEX fk_control_countermeasures_countermeasure_id ON control_countermeasures (countermeasure_id)")
    op.execute("ALTER TABLE control_countermeasures ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE control_countermeasures FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON control_countermeasures USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON control_countermeasures TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS control_countermeasures CASCADE")
