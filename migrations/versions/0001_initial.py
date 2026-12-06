"""Initial schema: tenants, inventory, intelligence, events, detection, cases, graph projection,
risk, plans, agents, audit, outbox. Row-level security on every tenant table."""
import os

from alembic import op

revision = "0001"
down_revision = None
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

# name -> (columns/constraints, force_rls, grants)
TENANT_TABLES = {
    "users": ("""
  email text NOT NULL, display_name text NOT NULL,
  role text NOT NULL CHECK (role IN ('viewer','analyst','approver','auditor','tenant_admin')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  token_version integer NOT NULL DEFAULT 1,
  UNIQUE (tenant_id, email)""", False, "SELECT, UPDATE"),
    "assets": ("""
  external_id text NOT NULL, name text NOT NULL, asset_type text NOT NULL,
  environment text, owner text, criticality integer CHECK (criticality BETWEEN 1 AND 5),
  lifecycle text NOT NULL DEFAULT 'active', tags jsonb NOT NULL DEFAULT '[]'::jsonb,
  internet_exposed boolean,
  safety_class text NOT NULL DEFAULT 'standard' CHECK (safety_class IN ('standard','ot','safety_critical')),
  data_label text NOT NULL DEFAULT 'imported' CHECK (data_label IN ('synthetic','imported')),
  UNIQUE (tenant_id, external_id)""", True, None),
    "business_services": ("""
  external_id text NOT NULL, name text NOT NULL, owner text,
  criticality integer CHECK (criticality BETWEEN 1 AND 5),
  rto_minutes integer, rpo_minutes integer,
  data_label text NOT NULL DEFAULT 'imported',
  UNIQUE (tenant_id, external_id)""", True, None),
    "asset_services": ("""
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  service_id uuid NOT NULL REFERENCES business_services(id) ON DELETE CASCADE,
  UNIQUE (tenant_id, asset_id, service_id)""", True, None),
    "service_dependencies": ("""
  service_id uuid NOT NULL REFERENCES business_services(id) ON DELETE CASCADE,
  depends_on_id uuid NOT NULL REFERENCES business_services(id) ON DELETE CASCADE,
  dependency_type text NOT NULL DEFAULT 'runtime',
  redundant boolean NOT NULL DEFAULT false,
  confidence numeric NOT NULL DEFAULT 1.0,
  UNIQUE (tenant_id, service_id, depends_on_id)""", True, None),
    "identities": ("""
  external_id text NOT NULL, principal_type text NOT NULL, display_name text,
  status text NOT NULL DEFAULT 'active', roles jsonb NOT NULL DEFAULT '[]'::jsonb,
  UNIQUE (tenant_id, external_id)""", True, None),
    "identity_assets": ("""
  identity_id uuid NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  basis text NOT NULL DEFAULT 'documented_entitlement',
  UNIQUE (tenant_id, identity_id, asset_id)""", True, None),
    "software_components": ("""
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  name text NOT NULL, vendor text, product text, component_version text,
  purl text, cpe text,
  UNIQUE NULLS NOT DISTINCT (tenant_id, asset_id, name, vendor, product, component_version)""", True, None),
    "vulnerability_findings": ("""
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  component_id uuid NOT NULL REFERENCES software_components(id) ON DELETE CASCADE,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id),
  match_basis text NOT NULL, confidence numeric NOT NULL,
  status text NOT NULL CHECK (status IN ('candidate','open','resolved','false_positive')),
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, component_id, vulnerability_id)""", True, None),
    "import_jobs": ("""
  kind text NOT NULL, status text NOT NULL, actor_id uuid,
  total integer NOT NULL DEFAULT 0, accepted integer NOT NULL DEFAULT 0,
  duplicates integer NOT NULL DEFAULT 0, quarantined integer NOT NULL DEFAULT 0,
  detail jsonb NOT NULL DEFAULT '{}'::jsonb, finished_at timestamptz""", True, None),
    "events": ("""
  event_id text NOT NULL, source text NOT NULL, schema_version text NOT NULL,
  observed_at timestamptz NOT NULL, ingested_at timestamptz NOT NULL DEFAULT now(),
  event_class text NOT NULL, outcome text, severity text NOT NULL,
  asset_id uuid NOT NULL REFERENCES assets(id),
  attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
  evidence_ref text, classification text NOT NULL, raw_sha256 text NOT NULL,
  import_job_id uuid,
  search tsvector GENERATED ALWAYS AS (to_tsvector('simple',
     coalesce(event_class,'') || ' ' || coalesce(outcome,'') || ' ' || coalesce(source,'') || ' ' ||
     coalesce(event_id,'') || ' ' || coalesce(attributes::text,''))) STORED,
  UNIQUE (tenant_id, source, event_id)""", True, None),
    "quarantine": ("""
  kind text NOT NULL, reason text NOT NULL, raw jsonb NOT NULL, raw_sha256 text NOT NULL,
  import_job_id uuid, resolved boolean NOT NULL DEFAULT false""", True, None),
    "alerts": ("""
  rule_id text NOT NULL, rule_version text NOT NULL, dedup_key text NOT NULL,
  severity text NOT NULL, status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','closed')),
  disposition text CHECK (disposition IN ('true_positive','false_positive','benign')),
  disposition_note text,
  asset_id uuid NOT NULL REFERENCES assets(id), finding_id uuid REFERENCES vulnerability_findings(id),
  title text NOT NULL, reasons jsonb NOT NULL DEFAULT '[]'::jsonb, evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  window_start timestamptz, window_end timestamptz,
  kev_escalation boolean NOT NULL DEFAULT false,
  priority numeric, priority_detail jsonb NOT NULL DEFAULT '{}'::jsonb,
  suppressed_until timestamptz,
  UNIQUE (tenant_id, dedup_key)""", True, None),
    "alert_events": ("""
  alert_id uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  event_id uuid NOT NULL REFERENCES events(id),
  UNIQUE (tenant_id, alert_id, event_id)""", True, None),
    "incidents": ("""
  title text NOT NULL,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','investigating','contained_simulated','closed')),
  severity text NOT NULL, owner_id uuid, disposition text, summary text""", True, None),
    "incident_alerts": ("""
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  alert_id uuid NOT NULL REFERENCES alerts(id),
  UNIQUE (tenant_id, incident_id, alert_id)""", True, None),
    "incident_timeline": ("""
  incident_id uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at timestamptz NOT NULL, kind text NOT NULL, description text NOT NULL,
  ref_type text, ref_id text, actor_id uuid""", True, None),
    "evidence": ("""
  uri text NOT NULL, sha256 text NOT NULL, collected_at timestamptz NOT NULL,
  classification text NOT NULL, custody jsonb NOT NULL DEFAULT '[]'::jsonb,
  valid_until timestamptz, incident_id uuid REFERENCES incidents(id),
  description text, content_path text, size_bytes integer""", True, None),
    "risk_assessments": ("""
  asset_id uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
  finding_id uuid NOT NULL REFERENCES vulnerability_findings(id) ON DELETE CASCADE,
  score numeric, model_version text NOT NULL, inputs jsonb NOT NULL, components jsonb NOT NULL,
  coverage numeric NOT NULL, kev_flag boolean NOT NULL DEFAULT false,
  explanation text NOT NULL, uncertainty text NOT NULL, computed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, finding_id, model_version)""", True, None),
    "risk_scenarios": ("""
  name text NOT NULL, request jsonb NOT NULL, result jsonb NOT NULL, model_version text NOT NULL,
  actor_id uuid""", True, None),
    "action_plans": ("""
  incident_id uuid REFERENCES incidents(id),
  action_type text NOT NULL, registry_version text NOT NULL,
  target_asset_ids jsonb NOT NULL, rationale text NOT NULL,
  supporting_evidence_ids jsonb NOT NULL DEFAULT '[]'::jsonb,
  preconditions jsonb NOT NULL DEFAULT '[]'::jsonb, expected_outcome text NOT NULL,
  scope_hash text NOT NULL, policy_version text NOT NULL, requested_by uuid NOT NULL,
  approval_requirements jsonb NOT NULL DEFAULT '{}'::jsonb,
  expires_at timestamptz NOT NULL, idempotency_key text NOT NULL,
  simulation_summary jsonb, rollback_description text NOT NULL,
  state text NOT NULL, policy_decision jsonb NOT NULL DEFAULT '{}'::jsonb,
  approval_digest text,
  UNIQUE (tenant_id, idempotency_key)""", True, None),
    "plan_reviews": ("""
  plan_id uuid NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
  reviewer_id uuid NOT NULL, decision text NOT NULL, digest text NOT NULL, comment text,
  outcome text NOT NULL""", True, None),
    "agent_runs": ("""
  task_type text NOT NULL, status text NOT NULL, incident_id uuid REFERENCES incidents(id),
  actor_id uuid NOT NULL, request jsonb NOT NULL, result jsonb, provider text NOT NULL, model text,
  tokens_used integer NOT NULL DEFAULT 0, error text""", True, None),
    "exports": ("""
  incident_id uuid REFERENCES incidents(id), actor_id uuid NOT NULL, path text NOT NULL,
  manifest jsonb NOT NULL, signature text NOT NULL""", True, None),
    "connector_state": ("""
  connector_id text NOT NULL, status text NOT NULL DEFAULT 'never_synced',
  last_cursor text, last_sync_at timestamptz, last_error text, dataset_id uuid,
  UNIQUE (tenant_id, connector_id)""", True, None),
    "graph_nodes": ("""
  node_key text NOT NULL, label text NOT NULL, ref_id text, namespace text NOT NULL DEFAULT 'tenant',
  props jsonb NOT NULL DEFAULT '{}'::jsonb, data_label text NOT NULL DEFAULT 'imported',
  UNIQUE (tenant_id, node_key)""", True, None),
    "graph_edges": ("""
  src_key text NOT NULL, rel text NOT NULL, dst_key text NOT NULL,
  valid_from timestamptz, valid_to timestamptz, observed_at timestamptz,
  confidence numeric NOT NULL DEFAULT 1.0, asserted boolean NOT NULL DEFAULT true,
  inference_rule_version text,
  UNIQUE (tenant_id, src_key, rel, dst_key)""", True, None),
    "outbox": ("""
  topic text NOT NULL, payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','processing','done','dead')),
  attempts integer NOT NULL DEFAULT 0, dedup_key text,
  lease_owner text, lease_until timestamptz, available_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz, last_error text""", False, None),
}

INDEXES = [
    "CREATE INDEX ON events (tenant_id, observed_at DESC, id)",
    "CREATE INDEX ON events (tenant_id, asset_id, event_class, observed_at)",
    "CREATE INDEX ON events USING gin (search)",
    "CREATE INDEX ON assets (tenant_id, created_at DESC, id)",
    "CREATE INDEX ON alerts (tenant_id, status, priority DESC)",
    "CREATE INDEX ON vulnerability_findings (tenant_id, asset_id)",
    "CREATE INDEX ON graph_edges (tenant_id, src_key)",
    "CREATE INDEX ON graph_edges (tenant_id, dst_key)",
    "CREATE UNIQUE INDEX outbox_pending_dedup ON outbox (tenant_id, dedup_key) WHERE status = 'pending'",
    "CREATE INDEX ON outbox (status, available_at, created_at)",
]


def upgrade() -> None:
    pw = os.environ.get("ACIP_APP_DB_PASSWORD", "acip_app_dev").replace("'", "''")
    op.execute(f"""
    DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN
        CREATE ROLE {APP_ROLE} LOGIN PASSWORD '{pw}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
      END IF;
    END $$;""")
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}")

    op.execute("""
    CREATE FUNCTION app_current_tenant() RETURNS uuid LANGUAGE sql STABLE AS
    $$ SELECT nullif(current_setting('app.tenant_id', true), '')::uuid $$;""")

    op.execute("""
    CREATE TABLE tenants (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      slug text NOT NULL UNIQUE, name text NOT NULL, sector text NOT NULL DEFAULT 'information_technology',
      policy_profile text NOT NULL DEFAULT 'mvp-read-only', retention_profile text NOT NULL DEFAULT 'demo',
      emergency_stop boolean NOT NULL DEFAULT false, is_demo boolean NOT NULL DEFAULT false,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
      version integer NOT NULL DEFAULT 1)""")
    op.execute("ALTER TABLE tenants ENABLE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_self ON tenants USING (id = app_current_tenant()) "
               "WITH CHECK (id = app_current_tenant())")
    op.execute(f"GRANT SELECT, UPDATE ON tenants TO {APP_ROLE}")

    # Shared public / synthetic reference namespace (no tenant data).
    op.execute("""
    CREATE TABLE reference_datasets (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      source_id text NOT NULL, dataset_version text NOT NULL, classification text NOT NULL
        CHECK (classification IN ('public','synthetic')),
      uri text NOT NULL, retrieved_at timestamptz NOT NULL, source_modified_at timestamptz,
      parser_version text NOT NULL, sha256 text NOT NULL, license text NOT NULL,
      record_count integer NOT NULL, loaded_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE (source_id, sha256))""")
    op.execute("""
    CREATE TABLE vulnerabilities (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      external_id text NOT NULL UNIQUE,
      namespace text NOT NULL CHECK (namespace IN ('public','synthetic')),
      title text, description text, vendor text, product text,
      cvss_score numeric, cvss_vector text, cvss_source text,
      epss numeric, epss_date date,
      kev_listed boolean NOT NULL DEFAULT false, kev_date_added date, kev_due_date date,
      kev_dataset_id uuid REFERENCES reference_datasets(id),
      affected jsonb NOT NULL DEFAULT '[]'::jsonb,
      dataset_id uuid REFERENCES reference_datasets(id),
      source_modified_at timestamptz, record_hash text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("CREATE INDEX ON vulnerabilities (kev_listed, external_id)")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON reference_datasets, vulnerabilities TO {APP_ROLE}")

    for name, (cols, force, grants) in TENANT_TABLES.items():
        op.execute(f"CREATE TABLE {name} ({COMMON},{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        if force:
            op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT {grants or 'SELECT, INSERT, UPDATE, DELETE'} ON {name} TO {APP_ROLE}")

    # Audit log: append-only for the application role (no UPDATE / DELETE grant).
    op.execute("""
    CREATE TABLE audit_log (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigserial NOT NULL UNIQUE,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      actor_id uuid, action text NOT NULL, object_type text NOT NULL, object_id text,
      decision text NOT NULL, reason text NOT NULL DEFAULT '', policy_version text,
      before_hash text, after_hash text, evidence_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
      correlation_id text, at timestamptz NOT NULL, prev_hash text NOT NULL, entry_hash text NOT NULL)""")
    op.execute("ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE audit_log FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON audit_log USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON audit_log TO {APP_ROLE}")
    op.execute(f"GRANT USAGE, SELECT ON SEQUENCE audit_log_seq_seq TO {APP_ROLE}")
    op.execute("CREATE INDEX ON audit_log (tenant_id, seq DESC)")

    for stmt in INDEXES:
        op.execute(stmt)

    # Narrow SECURITY DEFINER entry points. users/tenants/outbox are ENABLE (not FORCE) RLS so
    # these owner-defined functions can read across tenants; the app role itself cannot.
    op.execute("""
    CREATE FUNCTION auth_lookup_user(p_slug text, p_email text)
    RETURNS TABLE (user_id uuid, tenant_id uuid, role text, token_version integer, status text)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
      SELECT u.id, u.tenant_id, u.role, u.token_version, u.status
      FROM users u JOIN tenants t ON t.id = u.tenant_id
      WHERE t.slug = p_slug AND u.email = p_email $$;""")
    op.execute("""
    CREATE FUNCTION claim_outbox(p_worker text, p_limit integer, p_lease_seconds integer)
    RETURNS TABLE (id uuid, tenant_id uuid, topic text, payload jsonb, attempts integer)
    LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
      UPDATE outbox o SET status = 'processing', lease_owner = p_worker,
             lease_until = now() + make_interval(secs => p_lease_seconds), attempts = o.attempts + 1,
             updated_at = now()
      WHERE o.id IN (
        SELECT c.id FROM outbox c
        WHERE c.available_at <= now()
          AND (c.status = 'pending' OR (c.status = 'processing' AND c.lease_until < now()))
        ORDER BY c.created_at FOR UPDATE SKIP LOCKED LIMIT p_limit)
      RETURNING o.id, o.tenant_id, o.topic, o.payload, o.attempts $$;""")
    op.execute("REVOKE ALL ON FUNCTION auth_lookup_user(text, text) FROM PUBLIC")
    op.execute("REVOKE ALL ON FUNCTION claim_outbox(text, integer, integer) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION auth_lookup_user(text, text) TO {APP_ROLE}")
    op.execute(f"GRANT EXECUTE ON FUNCTION claim_outbox(text, integer, integer) TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS claim_outbox(text, integer, integer)")
    op.execute("DROP FUNCTION IF EXISTS auth_lookup_user(text, text)")
    op.execute("DROP TABLE IF EXISTS audit_log CASCADE")
    for name in reversed(list(TENANT_TABLES)):
        op.execute(f"DROP TABLE IF EXISTS {name} CASCADE")
    op.execute("DROP TABLE IF EXISTS vulnerabilities, reference_datasets, tenants CASCADE")
    op.execute("DROP FUNCTION IF EXISTS app_current_tenant()")
