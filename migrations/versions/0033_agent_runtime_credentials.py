"""Machine credentials for agent runtimes (owner decision of 2026-12-22).

``machine_credentials.kind`` gains ``agent_runtime``. Such a credential names the one agent it may ask decisions
for (``agent_ref``, the agent's external id); a collector credential names none.

``ai_decisions.machine_credential_id``: the credential whose key signed the request; empty for a request a signed-in
person sent. ``ai_decisions.request_signature_sha256``: the digest of that signature. The pair is unique, so one
signed request is decided once and a captured copy cannot be sent again.

Revision ID: 0033
Revises: 0032
"""
from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE machine_credentials DROP CONSTRAINT machine_credentials_kind_check")
    op.execute("ALTER TABLE machine_credentials ADD CONSTRAINT machine_credentials_kind_check CHECK (kind IN ('collector', 'agent_runtime'))")
    op.execute("ALTER TABLE machine_credentials ADD COLUMN agent_ref text CHECK (length(agent_ref) BETWEEN 1 AND 200)")
    # Only a runtime credential names an agent. That a runtime credential names one is checked at registration, not
    # here: after a downgrade and a second upgrade a runtime credential has lost its agent, and it must stay a row that
    # can still be revoked (it can ask nothing, because it names no agent).
    op.execute("ALTER TABLE machine_credentials ADD CONSTRAINT machine_credentials_agent_ref_kind "
               "CHECK (kind = 'agent_runtime' OR agent_ref IS NULL)")
    op.execute("ALTER TABLE ai_decisions ADD COLUMN machine_credential_id uuid REFERENCES machine_credentials(id)")
    op.execute("ALTER TABLE ai_decisions ADD COLUMN request_signature_sha256 text CHECK (length(request_signature_sha256) = 64)")
    op.execute("ALTER TABLE ai_decisions ADD CONSTRAINT ai_decisions_signed_pair "
               "CHECK ((machine_credential_id IS NULL) = (request_signature_sha256 IS NULL))")
    op.execute("CREATE UNIQUE INDEX ai_decisions_machine_signature ON ai_decisions (machine_credential_id, request_signature_sha256) "
               "WHERE machine_credential_id IS NOT NULL")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ai_decisions_machine_signature")
    op.execute("ALTER TABLE ai_decisions DROP COLUMN IF EXISTS request_signature_sha256")
    op.execute("ALTER TABLE ai_decisions DROP COLUMN IF EXISTS machine_credential_id")
    op.execute("ALTER TABLE machine_credentials DROP CONSTRAINT IF EXISTS machine_credentials_agent_ref_kind")
    op.execute("ALTER TABLE machine_credentials DROP COLUMN IF EXISTS agent_ref")
    op.execute("ALTER TABLE machine_credentials DROP CONSTRAINT machine_credentials_kind_check")
    # Nothing is deleted on the way down: a credential of the newer kind stays as a row that nothing can use, and the
    # check applies to new rows only.
    op.execute("ALTER TABLE machine_credentials ADD CONSTRAINT machine_credentials_kind_check CHECK (kind IN ('collector')) NOT VALID")
