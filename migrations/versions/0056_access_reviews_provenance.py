"""Access review decisions (capability 041) and signed provenance statements (capability 066).

``access_review_decisions`` is append-only: one person's decision about one identity's authorization for one asset. It
removes nothing anywhere.

``provenance_signers`` holds public keys the tenant registers for its build systems (never a private key); a row can be
ended once by revoking it. ``provenance_attestations`` and ``provenance_subjects`` are append-only and hold what a
signed statement names: its digest, predicate type, builder identifier and the artifact digests. The statement itself
is not stored.

Revision ID: 0056
Revises: 0055
"""
from alembic import op

revision = "0056"
down_revision = "0055"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("access_review_decisions", "provenance_signers", "provenance_attestations", "provenance_subjects")


def upgrade() -> None:
    op.execute("""CREATE TABLE access_review_decisions (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      identity_id uuid NOT NULL REFERENCES identities(id),
      asset_id uuid NOT NULL REFERENCES assets(id),
      decision text NOT NULL CHECK (decision IN ('keep', 'flag_for_removal')),
      note text CHECK (note IS NULL OR char_length(note) <= 1000),
      reviewed_by uuid NOT NULL)""")
    op.execute("CREATE INDEX access_review_decisions_pair ON access_review_decisions (identity_id, asset_id, created_at DESC)")
    op.execute("CREATE INDEX access_review_decisions_asset ON access_review_decisions (asset_id)")
    op.execute("""CREATE TABLE provenance_signers (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
      algorithm text NOT NULL CHECK (algorithm = 'ed25519'),
      public_key text NOT NULL,
      key_sha256 text NOT NULL CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
      created_by uuid NOT NULL,
      revoked_at timestamptz, revoked_by uuid,
      CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
      UNIQUE (tenant_id, key_sha256))""")
    op.execute("""CREATE TABLE provenance_attestations (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
      signer_id uuid NOT NULL REFERENCES provenance_signers(id),
      envelope_sha256 text NOT NULL CHECK (envelope_sha256 ~ '^[0-9a-f]{64}$'),
      predicate_type text NOT NULL CHECK (char_length(predicate_type) BETWEEN 1 AND 300),
      builder_id text CHECK (builder_id IS NULL OR char_length(builder_id) BETWEEN 1 AND 500),
      subjects integer NOT NULL,
      parser_version text NOT NULL,
      imported_by uuid NOT NULL,
      UNIQUE (tenant_id, envelope_sha256))""")
    op.execute("CREATE INDEX provenance_attestations_signer ON provenance_attestations (signer_id)")
    op.execute("""CREATE TABLE provenance_subjects (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      attestation_id uuid NOT NULL REFERENCES provenance_attestations(id),
      name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 500),
      sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'))""")
    op.execute("CREATE INDEX provenance_subjects_attestation ON provenance_subjects (attestation_id)")
    op.execute("CREATE INDEX provenance_subjects_digest ON provenance_subjects (tenant_id, sha256)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (revoked_at, revoked_by) ON provenance_signers TO {APP_ROLE}")


def downgrade() -> None:
    for t in ("provenance_subjects", "provenance_attestations", "provenance_signers", "access_review_decisions"):
        op.execute(f"DROP TABLE IF EXISTS {t}")
