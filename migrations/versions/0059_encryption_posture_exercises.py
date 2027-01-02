"""Encryption requirements and statements (capability 048) and exercise outcomes (capabilities 087, 090).

All four tables are append-only. The newest requirement per criticality and the newest statement per asset are the
ones in force; whether an asset meets its requirement is derived on read and never stored. Exercise outcomes hold
the allow-listed fields of an operator-supplied document.

Revision ID: 0059
Revises: 0058
"""
from alembic import op

revision = "0059"
down_revision = "0058"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"
TENANT_TABLES = ("encryption_requirements", "encryption_statements", "exercise_imports", "exercise_outcomes")
_HEAD = """id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      tenant_id uuid NOT NULL REFERENCES tenants(id),
      created_at timestamptz NOT NULL DEFAULT clock_timestamp(),"""
_STATED = "('yes', 'no', 'unknown')"


def upgrade() -> None:
    op.execute(f"""CREATE TABLE encryption_requirements ({_HEAD}
      criticality integer NOT NULL CHECK (criticality BETWEEN 1 AND 5),
      at_rest_required boolean NOT NULL, in_transit_required boolean NOT NULL,
      set_by uuid NOT NULL)""")
    op.execute("CREATE INDEX encryption_requirements_newest ON encryption_requirements (tenant_id, criticality, created_at DESC)")
    op.execute(f"""CREATE TABLE encryption_statements ({_HEAD}
      asset_id uuid NOT NULL REFERENCES assets(id),
      at_rest text NOT NULL CHECK (at_rest IN {_STATED}),
      in_transit text NOT NULL CHECK (in_transit IN {_STATED}),
      note text CHECK (note IS NULL OR char_length(note) <= 1000),
      stated_by uuid NOT NULL)""")
    op.execute("CREATE INDEX encryption_statements_asset ON encryption_statements (asset_id, created_at DESC)")
    op.execute(f"""CREATE TABLE exercise_imports ({_HEAD}
      name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
      held_on date NOT NULL,
      approval_reference text NOT NULL CHECK (char_length(approval_reference) BETWEEN 1 AND 200),
      outcome_count integer NOT NULL,
      file_sha256 text NOT NULL CHECK (file_sha256 ~ '^[0-9a-f]{{64}}$'), parser_version text NOT NULL, imported_by uuid NOT NULL)""")
    op.execute("CREATE INDEX exercise_imports_newest ON exercise_imports (tenant_id, held_on DESC)")
    op.execute(f"""CREATE TABLE exercise_outcomes ({_HEAD}
      import_id uuid NOT NULL REFERENCES exercise_imports(id),
      outcome_ref text NOT NULL CHECK (char_length(outcome_ref) BETWEEN 1 AND 200),
      technique_id text CHECK (technique_id IS NULL OR char_length(technique_id) BETWEEN 1 AND 20),
      technique_in_bundled_list boolean,
      result text NOT NULL CHECK (result IN ('detected', 'blocked', 'not_detected', 'not_tested')),
      control_ref_stated text CHECK (control_ref_stated IS NULL OR char_length(control_ref_stated) BETWEEN 1 AND 100),
      control_id uuid REFERENCES controls(id))""")
    op.execute("CREATE INDEX exercise_outcomes_import ON exercise_outcomes (import_id)")
    op.execute("CREATE INDEX exercise_outcomes_control ON exercise_outcomes (control_id)")
    for t in TENANT_TABLES:
        op.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_isolation ON {t} USING (tenant_id = app_current_tenant()) "
                   "WITH CHECK (tenant_id = app_current_tenant())")
        op.execute(f"GRANT SELECT, INSERT ON {t} TO {APP_ROLE}")


def downgrade() -> None:
    for t in reversed(TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {t}")
