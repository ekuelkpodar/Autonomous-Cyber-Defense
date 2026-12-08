"""Recorded proposals to change a rule's parameters.

A proposal stores the candidate parameters, the replay the server ran for them, the proposer's
reasons and a second person's decision. It is a record only: no row here is read by detection,
and approving one changes no rule. The rule changes through a code change that cites the proposal.

Revision ID: 0017
Revises: 0016
"""
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE rule_change_proposals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  rule_id text NOT NULL,
  rule_version text NOT NULL,
  current_params jsonb NOT NULL,
  proposed_params jsonb NOT NULL,
  replay jsonb NOT NULL,
  rationale text NOT NULL CHECK (length(rationale) >= 20),
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn')),
  submitted_by uuid NOT NULL,
  reviewed_by uuid,
  reviewed_at timestamptz,
  review_comment text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  CHECK (reviewed_by IS NULL OR reviewed_by <> submitted_by),
  CHECK ((status IN ('approved', 'rejected')) = (reviewed_by IS NOT NULL)))""")
    op.execute("ALTER TABLE rule_change_proposals ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE rule_change_proposals FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON rule_change_proposals USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON rule_change_proposals TO {APP_ROLE}")
    op.execute("CREATE INDEX rule_change_proposals_tenant_created ON rule_change_proposals (tenant_id, created_at DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS rule_change_proposals CASCADE")
