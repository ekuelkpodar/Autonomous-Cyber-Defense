"""Controls, obligations, evidence links and exceptions (capabilities 081-083, release gate T15).

No control status is stored anywhere: it is derived from these rows at read time, so evidence that
expires stops counting without any job having to run.
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

APP_ROLE = "acip_app"
COMMON = """
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  provenance jsonb NOT NULL DEFAULT '{}'::jsonb"""

REVIEW = """
  review_status text NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','accepted','rejected')),
  submitted_by uuid NOT NULL, reviewed_by uuid, reviewed_at timestamptz, review_comment text,
  CHECK (reviewed_by IS NULL OR reviewed_by <> submitted_by),
  CHECK ((review_status = 'pending') = (reviewed_by IS NULL))"""

TENANT_TABLES = {
    "controls": """
  framework text NOT NULL, framework_version text NOT NULL, control_ref text NOT NULL,
  title text NOT NULL, description text, source_url text, owner text,
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, framework, framework_version, control_ref)""",
    "obligations": """
  obligation_ref text NOT NULL, obligation_version text NOT NULL, title text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('binding_law','contract','voluntary_framework','internal_policy')),
  jurisdiction text, source_url text, citation text, effective_date date, scope text, owner text,
  applicability text NOT NULL DEFAULT 'not_reviewed'
    CHECK (applicability IN ('not_reviewed','applicable','not_applicable')),
  applicability_rationale text, reviewed_by uuid, reviewed_at timestamptz,
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  CHECK (applicability = 'not_reviewed' OR (reviewed_by IS NOT NULL AND applicability_rationale IS NOT NULL)),
  UNIQUE (tenant_id, obligation_ref, obligation_version)""",
    "obligation_controls": """
  obligation_id uuid NOT NULL REFERENCES obligations(id) ON DELETE CASCADE,
  control_id uuid NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  mapping_status text NOT NULL DEFAULT 'draft' CHECK (mapping_status IN ('draft','reviewed')),
  reviewed_by uuid, reviewed_at timestamptz,
  CHECK ((mapping_status = 'reviewed') = (reviewed_by IS NOT NULL)),
  UNIQUE (tenant_id, obligation_id, control_id)""",
    "control_evidence": f"""
  control_id uuid NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  evidence_id uuid NOT NULL REFERENCES evidence(id),
  result text NOT NULL CHECK (result IN ('pass','fail')), note text,{REVIEW},
  UNIQUE (tenant_id, control_id, evidence_id)""",
    "control_exceptions": f"""
  control_id uuid NOT NULL REFERENCES controls(id) ON DELETE CASCADE,
  reason text NOT NULL, expires_at timestamptz NOT NULL,{REVIEW}""",
}


def upgrade() -> None:
    for name, cols in TENANT_TABLES.items():
        op.execute(f"CREATE TABLE {name} ({COMMON},{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO {APP_ROLE}")
    op.execute("CREATE INDEX ON control_evidence (tenant_id, control_id)")
    op.execute("CREATE INDEX ON control_exceptions (tenant_id, control_id)")
    op.execute("CREATE INDEX ON obligation_controls (tenant_id, control_id)")
    # Exports are no longer always about an incident.
    op.execute("ALTER TABLE exports ADD COLUMN kind text NOT NULL DEFAULT 'incident' "
               "CHECK (kind IN ('incident','compliance'))")


def downgrade() -> None:
    op.execute("DELETE FROM exports WHERE kind <> 'incident'")
    op.execute("ALTER TABLE exports DROP COLUMN kind")
    for name in reversed(list(TENANT_TABLES)):
        op.execute(f"DROP TABLE IF EXISTS {name} CASCADE")
