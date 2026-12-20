"""History of a delegation's limits.

A delegation row is updated in place when it is imported again or revoked. Each row here says: from this moment
(the moment this platform recorded it) the delegation had these limits. Append-only for the application role.
Limits and references only: the purpose text and the delegator's free-text reference are not copied. Existing
delegations get one row dated at their last update, the earliest moment their present state is known to have stood.

Revision ID: 0026
Revises: 0025
"""
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

TS = """to_char({c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"""
# The same expression is used by packages/aigov/service.py; a change there needs a new migration only if the shape changes.
STATE = f"""jsonb_build_object('agent', a.external_id, 'parent', p.external_id, 'task_ref', d.task_ref,
  'allowed_actions', d.allowed_actions, 'allowed_tools', d.allowed_tools, 'resource_refs', d.resource_refs,
  'destination_refs', d.destination_refs, 'classification_ceiling', d.classification_ceiling,
  'starts_at', {TS.format(c='d.starts_at')}, 'expires_at', {TS.format(c='d.expires_at')},
  'max_depth', d.max_depth, 'budget_calls', d.budget_calls, 'revoked', d.revoked_at IS NOT NULL)"""


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_delegation_revisions (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      delegation_id uuid NOT NULL REFERENCES ai_delegations(id) ON DELETE CASCADE,
      external_id text NOT NULL,
      change text NOT NULL CHECK (change IN ('recorded','changed','revoked')),
      state jsonb NOT NULL,
      effective_from timestamptz NOT NULL DEFAULT clock_timestamp(),
      changed_by uuid)""")
    op.execute("ALTER TABLE ai_delegation_revisions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_delegation_revisions FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON ai_delegation_revisions USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON ai_delegation_revisions TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_delegation_revisions_delegation_id ON ai_delegation_revisions (delegation_id, seq)")
    op.execute("CREATE INDEX ai_delegation_revisions_ref ON ai_delegation_revisions (tenant_id, external_id, effective_from)")
    op.execute(f"""INSERT INTO ai_delegation_revisions (tenant_id, delegation_id, external_id, change, state, effective_from)
                   SELECT d.tenant_id, d.id, d.external_id, 'recorded', {STATE}, d.updated_at
                   FROM ai_delegations d JOIN ai_agents a ON a.id = d.agent_id LEFT JOIN ai_delegations p ON p.id = d.parent_id""")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_delegation_revisions")
