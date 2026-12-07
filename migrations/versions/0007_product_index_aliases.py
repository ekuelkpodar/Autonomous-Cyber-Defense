"""Product index for vulnerabilities (so matching reads only plausible advisories) and
tenant-owned vendor/product aliases that map inventory names onto CPE vendor and product."""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None

APP_ROLE = "acip_app"


def upgrade() -> None:
    # Shared, derived from vulnerabilities.affected by trigger, so every feed writer keeps it current.
    op.execute("""
    CREATE TABLE vulnerability_products (
      product text NOT NULL,
      vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
      PRIMARY KEY (product, vulnerability_id))""")
    op.execute("CREATE INDEX ON vulnerability_products (vulnerability_id)")
    op.execute("""
    CREATE FUNCTION vulnerability_products_sync() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF TG_OP = 'UPDATE' THEN
        DELETE FROM vulnerability_products WHERE vulnerability_id = NEW.id;
      END IF;
      INSERT INTO vulnerability_products (product, vulnerability_id)
      SELECT DISTINCT replace(lower(btrim(e->>'product', E' \\t\\n\\r')), ' ', '_'), NEW.id
      FROM jsonb_array_elements(NEW.affected) e
      WHERE coalesce(btrim(e->>'product', E' \\t\\n\\r'), '') <> '';
      RETURN NULL;
    END $$""")
    op.execute("""CREATE TRIGGER vulnerability_products_ins AFTER INSERT ON vulnerabilities
                  FOR EACH ROW WHEN (jsonb_array_length(NEW.affected) > 0)
                  EXECUTE FUNCTION vulnerability_products_sync()""")
    op.execute("""CREATE TRIGGER vulnerability_products_upd AFTER UPDATE OF affected ON vulnerabilities
                  FOR EACH ROW WHEN (OLD.affected IS DISTINCT FROM NEW.affected)
                  EXECUTE FUNCTION vulnerability_products_sync()""")
    op.execute("""
    INSERT INTO vulnerability_products (product, vulnerability_id)
    SELECT DISTINCT replace(lower(btrim(e->>'product', E' \\t\\n\\r')), ' ', '_'), v.id
    FROM vulnerabilities v, jsonb_array_elements(v.affected) e
    WHERE coalesce(btrim(e->>'product', E' \\t\\n\\r'), '') <> ''""")
    op.execute(f"GRANT SELECT, INSERT, DELETE ON vulnerability_products TO {APP_ROLE}")

    op.execute("""CREATE TABLE product_aliases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  version integer NOT NULL DEFAULT 1,
  match_vendor text NOT NULL DEFAULT '',
  match_product text NOT NULL,
  cpe_vendor text NOT NULL,
  cpe_product text NOT NULL,
  note text,
  created_by uuid,
  UNIQUE (tenant_id, match_vendor, match_product))""")
    op.execute("ALTER TABLE product_aliases ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE product_aliases FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY tenant_isolation ON product_aliases USING (tenant_id = app_current_tenant()) "
               "WITH CHECK (tenant_id = app_current_tenant())")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON product_aliases TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS product_aliases CASCADE")
    op.execute("DROP TRIGGER IF EXISTS vulnerability_products_ins ON vulnerabilities")
    op.execute("DROP TRIGGER IF EXISTS vulnerability_products_upd ON vulnerabilities")
    op.execute("DROP FUNCTION IF EXISTS vulnerability_products_sync()")
    op.execute("DROP TABLE IF EXISTS vulnerability_products CASCADE")
