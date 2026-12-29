"""Versions of a published framework's identifier list, imported from operator-supplied files (directive of 2026-12-29).

Shared reference tables, like ``reference_datasets``: no tenant data. All three are append-only for the application
role. A version is ``available`` or ``quarantined`` from the moment it is stored and never changes; which version is
in use is the newest row of ``framework_activations``, so going back to an earlier version is a new row, not an edit.
Only identifiers, names and the publisher's own relations are held: no description text.

Revision ID: 0038
Revises: 0037
"""
from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"


def upgrade() -> None:
    op.execute("""CREATE TABLE framework_versions (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        framework text NOT NULL CHECK (framework ~ '^[a-z0-9][a-z0-9-]{2,63}$'),
        version text NOT NULL CHECK (length(version) BETWEEN 1 AND 64),
        source_sha256 text NOT NULL CHECK (source_sha256 ~ '^[0-9a-f]{64}$'),
        records_sha256 text NOT NULL CHECK (records_sha256 ~ '^[0-9a-f]{64}$'),
        parser_version text NOT NULL,
        state text NOT NULL CHECK (state IN ('available', 'quarantined')),
        problems jsonb NOT NULL DEFAULT '[]',
        record_count integer NOT NULL CHECK (record_count >= 0),
        counts jsonb NOT NULL DEFAULT '{}',
        publisher_note text CHECK (length(publisher_note) <= 500),
        imported_by text NOT NULL CHECK (length(imported_by) BETWEEN 1 AND 120),
        imported_at timestamptz NOT NULL DEFAULT now(),
        UNIQUE (framework, source_sha256))""")
    op.execute("""CREATE TABLE framework_version_records (
        version_id uuid NOT NULL REFERENCES framework_versions(id) ON DELETE CASCADE,
        record_id text NOT NULL CHECK (length(record_id) BETWEEN 1 AND 64),
        kind text NOT NULL CHECK (kind IN ('tactic', 'technique', 'sub-technique', 'mitigation')),
        name text NOT NULL CHECK (length(name) BETWEEN 1 AND 300),
        parent text,
        related jsonb NOT NULL DEFAULT '[]',
        PRIMARY KEY (version_id, record_id))""")
    op.execute("""CREATE TABLE framework_activations (
        seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        framework text NOT NULL,
        version_id uuid NOT NULL REFERENCES framework_versions(id),
        reason text NOT NULL CHECK (length(reason) BETWEEN 3 AND 500),
        activated_by text NOT NULL CHECK (length(activated_by) BETWEEN 1 AND 120),
        activated_at timestamptz NOT NULL DEFAULT now())""")
    op.execute("CREATE INDEX framework_activations_version ON framework_activations (version_id)")
    op.execute("CREATE INDEX framework_activations_latest ON framework_activations (framework, seq DESC)")
    op.execute(f"GRANT SELECT, INSERT ON framework_versions, framework_version_records, framework_activations TO {APP_ROLE}")


def downgrade() -> None:
    op.execute("DROP TABLE framework_activations")
    op.execute("DROP TABLE framework_version_records")
    op.execute("DROP TABLE framework_versions")
