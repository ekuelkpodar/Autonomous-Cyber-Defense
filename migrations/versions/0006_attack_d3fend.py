"""Shared public reference tables for ATT&CK techniques and D3FEND countermeasures. No tenant data."""
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""
    CREATE TABLE techniques (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      external_id text NOT NULL UNIQUE, stix_id text NOT NULL, name text NOT NULL,
      tactics jsonb NOT NULL DEFAULT '[]'::jsonb, platforms jsonb NOT NULL DEFAULT '[]'::jsonb,
      is_subtechnique boolean NOT NULL DEFAULT false, parent_external_id text, url text,
      attack_version text, source_modified_at timestamptz,
      dataset_id uuid REFERENCES reference_datasets(id), record_hash text NOT NULL,
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""
    CREATE TABLE countermeasures (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      external_id text NOT NULL UNIQUE, label text NOT NULL, tactic text, iri text,
      dataset_id uuid REFERENCES reference_datasets(id),
      created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("""
    CREATE TABLE technique_countermeasures (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      attack_id text NOT NULL, countermeasure_id uuid NOT NULL REFERENCES countermeasures(id) ON DELETE CASCADE,
      defensive_relation text, defensive_artifact text, offensive_relation text, offensive_artifact text,
      dataset_id uuid REFERENCES reference_datasets(id), created_at timestamptz NOT NULL DEFAULT now(),
      UNIQUE NULLS NOT DISTINCT (attack_id, countermeasure_id, defensive_relation, defensive_artifact,
                                 offensive_relation, offensive_artifact))""")
    op.execute("CREATE INDEX ON technique_countermeasures (attack_id)")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON techniques, countermeasures, technique_countermeasures TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS technique_countermeasures, countermeasures, techniques CASCADE")
