"""AI data security: document references with access rules, retrieval checks, memory revisions, AI components.

Metadata only. No document body, memory text, prompt, model file or embedding is stored: a document and a
memory revision are a reference, a version and a digest the caller states. `ai_retrieval_checks` is append-only.

Revision ID: 0024
Revises: 0023
"""
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

HEAD = """
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,"""
LABEL = "data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported'))"

TABLES: dict[str, tuple[str, str]] = {
    "ai_documents": (f"""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  doc_version text NOT NULL CHECK (length(doc_version) BETWEEN 1 AND 50),
  source_ref text NOT NULL,
  trust_label text NOT NULL DEFAULT 'unknown' CHECK (trust_label IN ('trusted','untrusted','unknown')),
  classification text CHECK (classification IN ('public','internal','restricted')),
  allowed_agents jsonb NOT NULL DEFAULT '[]'::jsonb,
  content_sha256 text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  revoked_at timestamptz,
  {LABEL},
  UNIQUE (tenant_id, external_id, doc_version)""", "SELECT, INSERT, UPDATE, DELETE"),
    "ai_retrieval_checks": ("""
  request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 200),
  phase text NOT NULL CHECK (phase IN ('retrieve','render')),
  parent_id uuid REFERENCES ai_retrieval_checks(id),
  agent_ref text NOT NULL, delegation_ref text, run_ref text,
  permitted jsonb NOT NULL DEFAULT '[]'::jsonb,
  withheld jsonb NOT NULL DEFAULT '[]'::jsonb,
  mode text NOT NULL CHECK (mode IN ('SHADOW','LOCAL_ENFORCE')),
  policy_version text NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now(),
  requested_by uuid""", "SELECT, INSERT"),
    "ai_memory_revisions": (f"""
  subject_ref text NOT NULL, task_ref text NOT NULL, memory_key text NOT NULL,
  revision_no integer NOT NULL CHECK (revision_no >= 1),
  kind text NOT NULL CHECK (kind IN ('fact','preference','task_note')),
  content_sha256 text NOT NULL,
  agent_ref text NOT NULL, run_ref text,
  source_kind text NOT NULL CHECK (source_kind IN ('document','tool_result','person','agent_inference')),
  source_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed','approved','rejected','revoked')),
  rollback_of integer,
  proposed_by uuid, reviewed_by uuid, reviewed_at timestamptz,
  expires_at timestamptz NOT NULL,
  {LABEL},
  CHECK (reviewed_by IS NULL OR proposed_by IS NULL OR reviewed_by <> proposed_by OR rollback_of IS NOT NULL),
  UNIQUE (tenant_id, subject_ref, task_ref, memory_key, revision_no)""", "SELECT, INSERT, UPDATE"),
    "ai_components": (f"""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  comp_version text NOT NULL CHECK (length(comp_version) BETWEEN 1 AND 50),
  kind text NOT NULL CHECK (kind IN ('model','prompt_template','embedding','dataset','tool_manifest','package')),
  name text NOT NULL, supplier text,
  digest_sha256 text,
  license text, training_provenance text, evaluated_at timestamptz,
  depends_on jsonb NOT NULL DEFAULT '[]'::jsonb,
  used_by_agents jsonb NOT NULL DEFAULT '[]'::jsonb,
  sbom_bom_ref text,
  approval_state text NOT NULL DEFAULT 'pending' CHECK (approval_state IN ('pending','approved','revoked')),
  approved_digest text, approved_by uuid, approved_at timestamptz, imported_by uuid,
  {LABEL},
  UNIQUE (tenant_id, external_id, comp_version)""", "SELECT, INSERT, UPDATE, DELETE"),
}


def upgrade() -> None:
    for name, (cols, grants) in TABLES.items():
        op.execute(f"CREATE TABLE {name} ({HEAD}{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT {grants} ON {name} TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_retrieval_checks_parent_id ON ai_retrieval_checks (parent_id)")
    op.execute("CREATE INDEX ai_retrieval_checks_created ON ai_retrieval_checks (tenant_id, created_at DESC, id DESC)")
    op.execute("CREATE INDEX ai_memory_revisions_created ON ai_memory_revisions (tenant_id, created_at DESC, id DESC)")


def downgrade() -> None:
    for name in reversed(list(TABLES)):
        op.execute(f"DROP TABLE IF EXISTS {name} CASCADE")
