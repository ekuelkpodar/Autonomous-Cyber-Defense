"""History of a document's access rule, and a person's review of a proposed framework link.

``ai_document_revisions``: a document row is updated in place when it is imported again or revoked. Each row
here says: from the moment this platform recorded it, this version of the document had this access rule.
Metadata only (source reference, labels, permitted agents, the stated content hash): no document text exists
anywhere in this platform. Existing documents get one row dated at their last update.

``ai_framework_link_reviews``: one person's decision on one proposed link between an AI rule and a framework
item, for one version of the reference catalog. A decision is a reviewer's opinion that the link is apt; it is
not evidence and not a statement of conformance. Both tables are append-only for the application role.

Revision ID: 0027
Revises: 0026
"""
from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

# The same expression is used by packages/aigov/datasec.py.
STATE = """jsonb_build_object('source_ref', d.source_ref, 'trust_label', d.trust_label, 'classification', d.classification,
  'allowed_agents', d.allowed_agents, 'content_sha256', d.content_sha256, 'status', d.status)"""

HEAD = """id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),"""


def _protect(table: str) -> None:
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY tenant_isolation ON {table} USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON {table} TO {APP_ROLE}")


def upgrade() -> None:
    op.execute(f"""CREATE TABLE ai_document_revisions ({HEAD}
      document_id uuid NOT NULL REFERENCES ai_documents(id) ON DELETE CASCADE,
      external_id text NOT NULL,
      doc_version text NOT NULL,
      change text NOT NULL CHECK (change IN ('recorded','changed','revoked')),
      state jsonb NOT NULL,
      effective_from timestamptz NOT NULL DEFAULT clock_timestamp(),
      changed_by uuid)""")
    _protect("ai_document_revisions")
    op.execute("CREATE INDEX ai_document_revisions_document_id ON ai_document_revisions (document_id, seq)")
    op.execute("CREATE INDEX ai_document_revisions_ref ON ai_document_revisions (tenant_id, external_id, seq)")
    op.execute(f"""INSERT INTO ai_document_revisions (tenant_id, document_id, external_id, doc_version, change, state, effective_from)
                   SELECT d.tenant_id, d.id, d.external_id, d.doc_version, 'recorded', {STATE}, d.updated_at FROM ai_documents d""")

    op.execute(f"""CREATE TABLE ai_framework_link_reviews ({HEAD}
      rule_id text NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 50),
      framework text NOT NULL CHECK (length(framework) BETWEEN 1 AND 100),
      item text NOT NULL CHECK (length(item) BETWEEN 1 AND 100),
      catalog_version text NOT NULL,
      decision text NOT NULL CHECK (decision IN ('accepted','rejected')),
      reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
      reviewed_by uuid NOT NULL,
      reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    _protect("ai_framework_link_reviews")
    op.execute("CREATE INDEX ai_framework_link_reviews_link ON ai_framework_link_reviews (tenant_id, rule_id, framework, item, seq)")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_framework_link_reviews")
    op.execute("DROP TABLE IF EXISTS ai_document_revisions")
