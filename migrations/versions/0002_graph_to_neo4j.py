"""The graph projection moves to Neo4j: drop the PostgreSQL projection tables.

Nothing is migrated: the projection is rebuilt from the source tables by the ``graph.project``
worker job (or ``make graph-rebuild``). Downgrade recreates the empty tables with their
row-level security; rebuild the projection afterwards with the older code.
"""
from alembic import op

revision = "0002"
down_revision = "0001"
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
TABLES = {
    "graph_nodes": """
  node_key text NOT NULL, label text NOT NULL, ref_id text, namespace text NOT NULL DEFAULT 'tenant',
  props jsonb NOT NULL DEFAULT '{}'::jsonb, data_label text NOT NULL DEFAULT 'imported',
  UNIQUE (tenant_id, node_key)""",
    "graph_edges": """
  src_key text NOT NULL, rel text NOT NULL, dst_key text NOT NULL,
  valid_from timestamptz, valid_to timestamptz, observed_at timestamptz,
  confidence numeric NOT NULL DEFAULT 1.0, asserted boolean NOT NULL DEFAULT true,
  inference_rule_version text,
  UNIQUE (tenant_id, src_key, rel, dst_key)""",
}


def upgrade() -> None:
    op.execute("DROP TABLE IF EXISTS graph_edges, graph_nodes")
    # One open sliding-window burst alert per asset is found by time overlap (rule version 2).
    op.execute("CREATE INDEX IF NOT EXISTS alerts_rule_asset_window ON alerts (tenant_id, rule_id, asset_id, window_start)")
    op.execute("CREATE INDEX IF NOT EXISTS events_auth_failures ON events (tenant_id, asset_id, observed_at) "
               "WHERE event_class = 'authentication' AND outcome = 'failure'")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events_auth_failures")
    op.execute("DROP INDEX IF EXISTS alerts_rule_asset_window")
    for name, cols in TABLES.items():
        op.execute(f"CREATE TABLE {name} ({COMMON},{cols})")
        op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {name} USING (tenant_id = app_current_tenant()) "
                   f"WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO {APP_ROLE}")
    op.execute("CREATE INDEX ON graph_edges (tenant_id, src_key)")
    op.execute("CREATE INDEX ON graph_edges (tenant_id, dst_key)")
