"""Local, reversible containment of an AI agent (owner directive of 2026-12-29, section 24).

One row per containment of one agent: proposed by one person, authorized by another, applied for a bounded lease,
released, then verified. The pause is not a change to the agent's record: while a row is ``applied`` and its lease
has not ended, the decision service denies that agent's requests. When the lease ends or the row is released the
agent's own record decides again, unchanged. Nothing outside this application is touched.

Revision ID: 0037
Revises: 0036
"""
from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("ai_containments",)


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_containments (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1,
      action text NOT NULL CHECK (action IN ('pause_agent')),
      action_version text NOT NULL,
      agent_id uuid NOT NULL REFERENCES ai_agents(id) ON DELETE CASCADE,
      agent_ref text NOT NULL,
      alert_id uuid NOT NULL REFERENCES alerts(id),
      incident_id uuid REFERENCES incidents(id),
      simulation_id uuid NOT NULL REFERENCES ai_simulations(id),
      reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 1000),
      lease_minutes integer NOT NULL CHECK (lease_minutes BETWEEN 5 AND 240),
      idempotency_key text NOT NULL,
      request_digest text NOT NULL,
      status text NOT NULL DEFAULT 'proposed' CHECK (status IN
        ('proposed','authorized','rejected','withdrawn','applied','released','verified','verification_failed')),
      proposed_by uuid NOT NULL,
      decided_by uuid, decided_at timestamptz, decision_comment text, authorization_expires_at timestamptz,
      applied_by uuid, applied_at timestamptz, expires_at timestamptz, policy_version text, applied_check jsonb,
      released_by uuid, released_at timestamptz, release_kind text CHECK (release_kind IN ('released','lease_ended')),
      verification jsonb, verified_by uuid, verified_at timestamptz,
      UNIQUE (tenant_id, idempotency_key),
      CHECK (decided_by IS NULL OR decided_by <> proposed_by),
      CHECK ((status IN ('applied','released','verified','verification_failed')) <= (applied_at IS NOT NULL AND expires_at IS NOT NULL)),
      CHECK (expires_at IS NULL OR expires_at <= applied_at + make_interval(mins => lease_minutes)))""")
    op.execute("CREATE INDEX ai_containments_agent ON ai_containments (agent_id, status, expires_at)")
    op.execute("CREATE INDEX ai_containments_alert ON ai_containments (alert_id)")
    op.execute("CREATE INDEX ai_containments_incident ON ai_containments (incident_id)")
    op.execute("CREATE INDEX ai_containments_simulation ON ai_containments (simulation_id)")
    op.execute("CREATE INDEX ai_containments_tenant_created ON ai_containments (tenant_id, created_at DESC)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT, UPDATE ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_containments")
