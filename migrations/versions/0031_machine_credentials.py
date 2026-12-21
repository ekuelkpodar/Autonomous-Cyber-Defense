"""Machine credentials and signed AI event batches (owner decision D-13).

``machine_credentials``: an Ed25519 public key a tenant administrator registered for a collector. The private key
never reaches this service. The application role may insert a row and may set only the two revocation columns.

``ai_event_batches``: one row per signed batch that was accepted, append-only. The pair (credential, body digest)
is unique, so the same signed body is stored once.

``ai_events.batch_id``: the signed batch an event arrived in; empty for an event a signed-in person imported.
The reference is checked at commit, because the batch row is written after its events, with their counts.

Revision ID: 0031
Revises: 0030
"""
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TABLES = ("machine_credentials", "ai_event_batches")


def upgrade() -> None:
    op.execute("""CREATE TABLE machine_credentials (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      name text NOT NULL CHECK (length(name) BETWEEN 1 AND 120),
      kind text NOT NULL CHECK (kind IN ('collector')),
      algorithm text NOT NULL CHECK (algorithm IN ('ed25519')),
      public_key text NOT NULL CHECK (length(public_key) = 44),
      key_sha256 text NOT NULL CHECK (length(key_sha256) = 64),
      created_by uuid,
      revoked_at timestamptz,
      revoked_by uuid,
      UNIQUE (tenant_id, key_sha256))""")
    op.execute("""CREATE TABLE ai_event_batches (
      id uuid PRIMARY KEY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      received_at timestamptz NOT NULL DEFAULT now(),
      credential_id uuid NOT NULL REFERENCES machine_credentials(id),
      message_version text NOT NULL,
      body_sha256 text NOT NULL CHECK (length(body_sha256) = 64),
      sent_at timestamptz NOT NULL,
      events integer NOT NULL, accepted integer NOT NULL, duplicates integer NOT NULL,
      conflicts integer NOT NULL, quarantined integer NOT NULL,
      UNIQUE (tenant_id, credential_id, body_sha256))""")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (revoked_at, revoked_by) ON machine_credentials TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_event_batches_credential_id ON ai_event_batches (credential_id)")
    op.execute("CREATE INDEX ai_event_batches_recent ON ai_event_batches (tenant_id, received_at DESC)")
    op.execute("ALTER TABLE ai_events ADD COLUMN batch_id uuid REFERENCES ai_event_batches(id) DEFERRABLE INITIALLY DEFERRED")
    op.execute("CREATE INDEX ai_events_batch_id ON ai_events (batch_id) WHERE batch_id IS NOT NULL")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_events DROP COLUMN IF EXISTS batch_id")
    op.execute("DROP TABLE IF EXISTS ai_event_batches")
    op.execute("DROP TABLE IF EXISTS machine_credentials")
