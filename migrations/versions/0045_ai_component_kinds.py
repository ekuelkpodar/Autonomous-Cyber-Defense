"""Three more declared kinds of AI component: a vector index, a pipeline and an inference endpoint.

A component is a declared, versioned record with an approval pinned to one digest. Nothing connects to the thing a
record names: a vector index or an endpoint listed here is a statement by whoever imported it.

Revision ID: 0045
Revises: 0044
"""
from alembic import op

revision = "0045"
down_revision = "0044"
branch_labels = None
depends_on = None
OLD = "'model','prompt_template','embedding','dataset','tool_manifest','package'"


def upgrade() -> None:
    op.execute("ALTER TABLE ai_components DROP CONSTRAINT ai_components_kind_check")
    op.execute(f"ALTER TABLE ai_components ADD CONSTRAINT ai_components_kind_check CHECK (kind IN ({OLD},'vector_index','pipeline','inference_endpoint'))")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_components DROP CONSTRAINT ai_components_kind_check")
    op.execute(f"ALTER TABLE ai_components ADD CONSTRAINT ai_components_kind_check CHECK (kind IN ({OLD})) NOT VALID")
