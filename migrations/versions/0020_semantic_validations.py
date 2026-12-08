"""Background validation of a tenant's RDF view against the shipped shapes.

A request validates only small tenants. Larger ones queue a job; this table is the job and its
result. A row is a record of one check at one moment, identified by the content hash of what was
checked. Only a completed job can carry a verdict: anything else has ``conforms`` NULL, which is
never a pass.

Revision ID: 0020
Revises: 0019
"""
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE semantic_validations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'completed', 'failed')),
  requested_by uuid NOT NULL,
  mapping_version text,
  triples integer,
  content_sha256 text,
  conforms boolean,
  result_count integer,
  report jsonb NOT NULL DEFAULT '{}'::jsonb,
  failure text,
  finished_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  CHECK (conforms IS NULL OR status = 'completed'),
  CHECK (status <> 'completed' OR (conforms IS NOT NULL AND content_sha256 IS NOT NULL AND finished_at IS NOT NULL)),
  CHECK (status <> 'failed' OR failure IS NOT NULL))""")
    # One job waiting per tenant: a second request returns the first.
    op.execute("CREATE UNIQUE INDEX semantic_validations_queued ON semantic_validations (tenant_id) WHERE status = 'queued'")
    op.execute("CREATE INDEX semantic_validations_tenant_created ON semantic_validations (tenant_id, created_at DESC)")
    op.execute("ALTER TABLE semantic_validations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE semantic_validations FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON semantic_validations USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON semantic_validations TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS semantic_validations CASCADE")
