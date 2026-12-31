"""Custody entries for evidence (capability 072) and continuity exercise records (capability 079).

Both tables are append-only: the application role may read and add rows, never change or delete one.

``evidence_custody`` holds what happened to an evidence record after it was registered: a read of the record through the
API, a hand-over a person states, and a check of the held copy against the registered digest. The time is the server's.

``continuity_exercises`` holds one person's record of an exercise for one business service, with the objectives the
service stated on the day the record was made, so a later change of an objective does not rewrite what was compared.

Revision ID: 0053
Revises: 0052
"""
from alembic import op

revision = "0053"
down_revision = "0052"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("evidence_custody", "continuity_exercises")


def upgrade() -> None:
    op.execute("""CREATE TABLE evidence_custody (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      evidence_id uuid NOT NULL REFERENCES evidence(id),
      actor_id uuid NOT NULL,
      action text NOT NULL CHECK (action IN ('accessed', 'transferred', 'copy_matches', 'copy_differs', 'copy_missing', 'copy_not_held')),
      holder text CHECK (holder IS NULL OR char_length(holder) BETWEEN 1 AND 200),
      note text CHECK (note IS NULL OR char_length(note) <= 1000),
      observed_sha256 text CHECK (observed_sha256 IS NULL OR observed_sha256 ~ '^[0-9a-f]{64}$'),
      CHECK ((action = 'transferred') = (holder IS NOT NULL)))""")
    op.execute("CREATE INDEX evidence_custody_evidence ON evidence_custody (evidence_id, created_at, id)")
    op.execute("""CREATE TABLE continuity_exercises (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      service_id uuid NOT NULL REFERENCES business_services(id),
      kind text NOT NULL CHECK (kind IN ('tabletop', 'restore_test', 'failover_test')),
      held_on date NOT NULL,
      scenario text NOT NULL CHECK (char_length(scenario) BETWEEN 1 AND 500),
      recovery_minutes integer CHECK (recovery_minutes IS NULL OR recovery_minutes >= 0),
      data_loss_minutes integer CHECK (data_loss_minutes IS NULL OR data_loss_minutes >= 0),
      rto_minutes_then integer,
      rpo_minutes_then integer,
      evidence_id uuid REFERENCES evidence(id),
      note text CHECK (note IS NULL OR char_length(note) <= 1000),
      recorded_by uuid NOT NULL)""")
    op.execute("CREATE INDEX continuity_exercises_service ON continuity_exercises (service_id, held_on DESC, created_at DESC)")
    op.execute("CREATE INDEX continuity_exercises_evidence ON continuity_exercises (evidence_id)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS continuity_exercises")
    op.execute("DROP TABLE IF EXISTS evidence_custody")
