"""A person's statement that a registered AI agent runs on, or uses, a listed cloud resource.

``ai_cloud_links``: one row per statement. It is declared by a named person and can be withdrawn by one; nothing
derives a link from a name, a tag or a type, and nothing observes one. The application role may insert a row and
may set only the two withdrawal columns afterwards, so what was declared, by whom and when cannot be rewritten.

Revision ID: 0029
Revises: 0028
"""
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE ai_cloud_links (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      seq bigint GENERATED ALWAYS AS IDENTITY,
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT now(),
      resource_id uuid NOT NULL REFERENCES ai_cloud_resources(id),
      agent_id uuid NOT NULL REFERENCES ai_agents(id) ON DELETE CASCADE,
      relation text NOT NULL CHECK (relation IN ('runs_on','uses')),
      declared_by uuid,
      withdrawn_at timestamptz,
      withdrawn_by uuid)""")
    op.execute("ALTER TABLE ai_cloud_links ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ai_cloud_links FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON ai_cloud_links USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT ON ai_cloud_links TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (withdrawn_at, withdrawn_by) ON ai_cloud_links TO {APP_ROLE}")
    op.execute("CREATE INDEX ai_cloud_links_resource_id ON ai_cloud_links (resource_id)")
    op.execute("CREATE INDEX ai_cloud_links_agent_id ON ai_cloud_links (agent_id)")
    op.execute("CREATE INDEX ai_cloud_links_recent ON ai_cloud_links (tenant_id, seq DESC)")
    op.execute("CREATE UNIQUE INDEX ai_cloud_links_one_standing ON ai_cloud_links (tenant_id, resource_id, agent_id, relation) "
               "WHERE withdrawn_at IS NULL")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS ai_cloud_links")
