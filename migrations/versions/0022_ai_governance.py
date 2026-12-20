"""AI agent governance: inventory, delegations, runtime events, authorization decisions, reviews.

Additive. Every table is tenant-scoped under forced row-level security. An agent is tied to an asset of
the inventory (its workload), so alerts, incidents, plans and the dependency graph keep working with it.

`ai_decisions` and `ai_events` are append-only for the application role: a decision is never edited, a
later decision supersedes it. `ai_fixture_effects` records what the in-process demo tool did; it is the
only "effect" this platform can have, and it is a row in this database.

Revision ID: 0022
Revises: 0021
"""
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

HEAD = """
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,"""
CLASSES = "('public','internal','restricted')"

# name -> (columns, grants, indexes)
TABLES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "ai_agents": ("""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  name text NOT NULL, owner text, purpose text, environment text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','retired')),
  approval_state text NOT NULL DEFAULT 'pending' CHECK (approval_state IN ('approved','pending','revoked')),
  asset_id uuid NOT NULL REFERENCES assets(id),
  identity_id uuid REFERENCES identities(id),
  model_provider text, model_name text, model_version text,
  last_seen_at timestamptz,
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, external_id)""", "SELECT, INSERT, UPDATE, DELETE", ("asset_id", "identity_id")),
    "ai_tools": ("""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  tool_version text NOT NULL CHECK (length(tool_version) BETWEEN 1 AND 50),
  name text NOT NULL, server_ref text,
  manifest_sha256 text NOT NULL,
  actions jsonb NOT NULL DEFAULT '[]'::jsonb,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('approved','pending','suspended')),
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, external_id, tool_version)""", "SELECT, INSERT, UPDATE, DELETE", ()),
    "ai_resources": (f"""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  name text NOT NULL, kind text NOT NULL,
  classification text CHECK (classification IN {CLASSES}),
  classification_source text NOT NULL DEFAULT 'tenant_record',
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, external_id)""", "SELECT, INSERT, UPDATE, DELETE", ()),
    "ai_destinations": (f"""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  name text NOT NULL, kind text NOT NULL,
  status text NOT NULL CHECK (status IN ('approved','reviewable','unapproved')),
  max_classification text NOT NULL DEFAULT 'public' CHECK (max_classification IN {CLASSES}),
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, external_id)""", "SELECT, INSERT, UPDATE, DELETE", ()),
    "ai_delegations": (f"""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  agent_id uuid NOT NULL REFERENCES ai_agents(id),
  delegator_ref text NOT NULL,
  delegator_identity_id uuid REFERENCES identities(id),
  parent_id uuid REFERENCES ai_delegations(id),
  task_ref text NOT NULL, purpose text,
  allowed_actions jsonb NOT NULL DEFAULT '[]'::jsonb,
  allowed_tools jsonb NOT NULL DEFAULT '[]'::jsonb,
  resource_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  destination_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
  classification_ceiling text NOT NULL DEFAULT 'public' CHECK (classification_ceiling IN {CLASSES}),
  starts_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  max_depth integer NOT NULL DEFAULT 1 CHECK (max_depth BETWEEN 1 AND 5),
  budget_calls integer NOT NULL DEFAULT 20 CHECK (budget_calls >= 0),
  calls_used integer NOT NULL DEFAULT 0 CHECK (calls_used >= 0),
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  CHECK (expires_at > starts_at), CHECK (calls_used <= budget_calls),
  UNIQUE (tenant_id, external_id)""", "SELECT, INSERT, UPDATE, DELETE", ("agent_id", "delegator_identity_id", "parent_id")),
    "ai_runs": ("""
  external_id text NOT NULL CHECK (length(external_id) BETWEEN 1 AND 200),
  trace_id text, agent_id uuid REFERENCES ai_agents(id), agent_ref text NOT NULL,
  task_ref text, delegation_ref text, parent_run_ref text,
  started_at timestamptz, ended_at timestamptz,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','ended','unknown')),
  UNIQUE (tenant_id, external_id)""", "SELECT, INSERT, UPDATE, DELETE", ("agent_id",)),
    "ai_events": ("""
  source_id text NOT NULL, event_id text NOT NULL, schema_version text NOT NULL,
  event_type text NOT NULL, occurred_at timestamptz NOT NULL, ingested_at timestamptz NOT NULL DEFAULT now(),
  run_ref text, trace_id text, request_id text, agent_ref text,
  body jsonb NOT NULL DEFAULT '{}'::jsonb,
  content_sha256 text NOT NULL, collector_id uuid,
  UNIQUE (tenant_id, source_id, event_id)""", "SELECT, INSERT", ()),
    "ai_decisions": ("""
  request_id text NOT NULL CHECK (length(request_id) BETWEEN 1 AND 200),
  request_digest text NOT NULL,
  run_ref text, agent_id uuid REFERENCES ai_agents(id), agent_ref text NOT NULL,
  tool_ref text NOT NULL, tool_version text, action text NOT NULL,
  resource_ref text, destination_ref text, delegation_ref text, task_ref text,
  outcome text NOT NULL CHECK (outcome IN ('ALLOW','DENY','REQUIRE_REVIEW','UNAVAILABLE')),
  reason_codes jsonb NOT NULL, facts jsonb NOT NULL DEFAULT '{}'::jsonb,
  obligations jsonb NOT NULL DEFAULT '[]'::jsonb,
  policy_version text NOT NULL,
  mode text NOT NULL CHECK (mode IN ('SHADOW','LOCAL_ENFORCE')),
  decided_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
  review_id uuid, alert_id uuid REFERENCES alerts(id), requested_by uuid""", "SELECT, INSERT",
                     ("agent_id", "alert_id")),
    "ai_reviews": ("""
  decision_id uuid NOT NULL REFERENCES ai_decisions(id),
  request_digest text NOT NULL, policy_version text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
  requested_by uuid NOT NULL, reviewed_by uuid, reviewed_at timestamptz, comment text,
  expires_at timestamptz NOT NULL, consumed_at timestamptz,
  CHECK (reviewed_by IS NULL OR reviewed_by <> requested_by),
  CHECK ((status IN ('approved','rejected')) = (reviewed_by IS NOT NULL)),
  UNIQUE (tenant_id, decision_id)""", "SELECT, INSERT, UPDATE", ("decision_id",)),
    "ai_fixture_effects": ("""
  decision_id uuid NOT NULL REFERENCES ai_decisions(id),
  request_id text NOT NULL,
  kind text NOT NULL, summary text NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, request_id)""", "SELECT, INSERT", ("decision_id",)),
}


def upgrade() -> None:
    for name, (cols, grants, fk_cols) in TABLES.items():
        op.execute(f"CREATE TABLE {name} ({HEAD}{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT {grants} ON {name} TO {APP_ROLE}")
        for col in fk_cols:
            op.execute(f"CREATE INDEX {name}_{col} ON {name} ({col})")
    op.execute("CREATE INDEX ai_events_run ON ai_events (tenant_id, run_ref, occurred_at)")
    op.execute("CREATE INDEX ai_decisions_run ON ai_decisions (tenant_id, run_ref, decided_at)")
    op.execute("CREATE INDEX ai_decisions_created ON ai_decisions (tenant_id, created_at DESC, id DESC)")
    op.execute("CREATE INDEX ai_decisions_request ON ai_decisions (tenant_id, request_id, decided_at DESC)")
    op.execute("CREATE INDEX ai_runs_created ON ai_runs (tenant_id, created_at DESC, id DESC)")


def downgrade() -> None:
    for name in reversed(list(TABLES)):
        op.execute(f"DROP TABLE IF EXISTS {name} CASCADE")
