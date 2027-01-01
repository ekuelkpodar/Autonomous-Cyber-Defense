"""Secret metadata (capability 049) and vendor assessments with sources and a review (capability 068).

``secret_records`` holds metadata about a secret: its name, kind, owner, where it is kept and when it was last rotated,
as the tenant states them. There is no column for a value and none may be added.

``vendors`` and ``vendor_assessments`` hold the tenant's own assessments of its suppliers. An assessment names at least
one evidence record as its source (``vendor_assessment_sources``, append-only) and counts for nothing until a person
other than its author has reviewed it.

Revision ID: 0055
Revises: 0054
"""
from alembic import op

revision = "0055"
down_revision = "0054"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("secret_records", "vendors", "vendor_assessments", "vendor_assessment_sources")
APPEND_ONLY = ("vendor_assessment_sources",)


def upgrade() -> None:
    op.execute("""CREATE TABLE secret_records (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1,
      external_id text NOT NULL CHECK (char_length(external_id) BETWEEN 1 AND 200),
      kind text NOT NULL CHECK (kind IN ('api_key', 'password', 'certificate', 'token', 'ssh_key', 'other')),
      owner text CHECK (owner IS NULL OR char_length(owner) BETWEEN 1 AND 200),
      store_label text CHECK (store_label IS NULL OR char_length(store_label) BETWEEN 1 AND 200),
      identity_id uuid REFERENCES identities(id),
      rotation_days integer CHECK (rotation_days IS NULL OR rotation_days BETWEEN 1 AND 3650),
      last_rotated_at timestamptz,
      expires_at timestamptz,
      status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retired')),
      recorded_by uuid NOT NULL,
      UNIQUE (tenant_id, external_id))""")
    op.execute("CREATE INDEX secret_records_identity ON secret_records (identity_id)")
    op.execute("""CREATE TABLE vendors (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1,
      external_id text NOT NULL CHECK (char_length(external_id) BETWEEN 1 AND 200),
      name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
      provides text CHECK (provides IS NULL OR char_length(provides) <= 500),
      criticality integer CHECK (criticality IS NULL OR criticality BETWEEN 1 AND 5),
      recorded_by uuid NOT NULL,
      UNIQUE (tenant_id, external_id))""")
    op.execute("""CREATE TABLE vendor_assessments (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1,
      vendor_id uuid NOT NULL REFERENCES vendors(id),
      conclusion text NOT NULL CHECK (conclusion IN ('acceptable', 'acceptable_with_conditions', 'not_acceptable')),
      summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 2000),
      valid_until date NOT NULL,
      assessed_by uuid NOT NULL,
      review_decision text CHECK (review_decision IN ('accepted', 'rejected')),
      reviewed_by uuid, reviewed_at timestamptz,
      review_comment text CHECK (review_comment IS NULL OR char_length(review_comment) <= 1000),
      CHECK ((review_decision IS NULL) = (reviewed_by IS NULL) AND (review_decision IS NULL) = (reviewed_at IS NULL)),
      CHECK (reviewed_by IS NULL OR reviewed_by <> assessed_by))""")
    op.execute("CREATE INDEX vendor_assessments_vendor ON vendor_assessments (vendor_id, created_at DESC)")
    op.execute("""CREATE TABLE vendor_assessment_sources (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      assessment_id uuid NOT NULL REFERENCES vendor_assessments(id),
      evidence_id uuid NOT NULL REFERENCES evidence(id),
      UNIQUE (tenant_id, assessment_id, evidence_id))""")
    op.execute("CREATE INDEX vendor_assessment_sources_assessment ON vendor_assessment_sources (assessment_id)")
    op.execute("CREATE INDEX vendor_assessment_sources_evidence ON vendor_assessment_sources (evidence_id)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT{'' if t in APPEND_ONLY else ', UPDATE'} ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    for t in ("vendor_assessment_sources", "vendor_assessments", "vendors", "secret_records"):
        op.execute(f"DROP TABLE IF EXISTS {t}")
