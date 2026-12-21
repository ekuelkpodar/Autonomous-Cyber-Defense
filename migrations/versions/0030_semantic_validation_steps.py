"""Background validation in bounded steps (owner decision D-9, 2026-12-21).

``semantic_validations`` gains the status ``running`` and progress columns. ``semantic_validation_graphs`` holds the
graph one job is checking, as compressed N-Triples in parts, from the step that builds it until the job ends:
every step then checks the same records, so the verdict is about one moment. The rows of a job are deleted in the
transaction that stores its verdict or its failure. Nothing else may read this table.

Revision ID: 0030
Revises: 0029
"""
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("ALTER TABLE semantic_validations DROP CONSTRAINT semantic_validations_status_check")
    op.execute("ALTER TABLE semantic_validations ADD CONSTRAINT semantic_validations_status_check "
               "CHECK (status IN ('queued', 'running', 'completed', 'failed'))")
    op.execute("""ALTER TABLE semantic_validations
                    ADD COLUMN built_at timestamptz, ADD COLUMN nodes_total integer, ADD COLUMN nodes_done integer NOT NULL DEFAULT 0,
                    ADD COLUMN steps integer NOT NULL DEFAULT 0,
                    ADD CONSTRAINT semantic_validations_running CHECK (status <> 'running' OR (built_at IS NOT NULL
                      AND nodes_total IS NOT NULL AND content_sha256 IS NOT NULL))""")
    # One job waiting or in progress per tenant.
    op.execute("DROP INDEX semantic_validations_queued")
    op.execute("CREATE UNIQUE INDEX semantic_validations_queued ON semantic_validations (tenant_id) WHERE status IN ('queued', 'running')")
    op.execute("""CREATE TABLE semantic_validation_graphs (
      validation_id uuid NOT NULL REFERENCES semantic_validations(id) ON DELETE CASCADE,
      part integer NOT NULL CHECK (part >= 0),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      content bytea NOT NULL,
      PRIMARY KEY (validation_id, part))""")
    op.execute("CREATE INDEX semantic_validation_graphs_tenant ON semantic_validation_graphs (tenant_id)")
    op.execute("ALTER TABLE semantic_validation_graphs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE semantic_validation_graphs FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON semantic_validation_graphs USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, DELETE ON semantic_validation_graphs TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS semantic_validation_graphs")
    op.execute("UPDATE semantic_validations SET status = 'failed', failure = 'downgraded' WHERE status = 'running'")
    op.execute("DROP INDEX semantic_validations_queued")
    op.execute("CREATE UNIQUE INDEX semantic_validations_queued ON semantic_validations (tenant_id) WHERE status = 'queued'")
    op.execute("ALTER TABLE semantic_validations DROP CONSTRAINT semantic_validations_running, DROP COLUMN built_at, "
               "DROP COLUMN nodes_total, DROP COLUMN nodes_done, DROP COLUMN steps")
    op.execute("ALTER TABLE semantic_validations DROP CONSTRAINT semantic_validations_status_check")
    op.execute("ALTER TABLE semantic_validations ADD CONSTRAINT semantic_validations_status_check "
               "CHECK (status IN ('queued', 'completed', 'failed'))")
