"""Carry the W3C trace context of the code that queued a message, so the worker's span joins the
same trace. NULL when telemetry is off.

Revision ID: 0012
Revises: 0011
"""
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None
APP_ROLE = "acip_app"

CLAIM = """
CREATE FUNCTION claim_outbox(p_worker text, p_limit integer, p_lease_seconds integer)
RETURNS TABLE (id uuid, tenant_id uuid, topic text, payload jsonb, attempts integer{extra_type})
LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$
  UPDATE outbox o SET status = 'processing', lease_owner = p_worker,
         lease_until = now() + make_interval(secs => p_lease_seconds), attempts = o.attempts + 1,
         updated_at = now()
  WHERE o.id IN (
    SELECT c.id FROM outbox c
    WHERE c.available_at <= now()
      AND (c.status = 'pending' OR (c.status = 'processing' AND c.lease_until < now()))
    ORDER BY c.created_at FOR UPDATE SKIP LOCKED LIMIT p_limit)
  RETURNING o.id, o.tenant_id, o.topic, o.payload, o.attempts{extra_col} $$;"""


def _replace(extra_type: str, extra_col: str) -> None:
    op.execute("DROP FUNCTION IF EXISTS claim_outbox(text, integer, integer)")
    op.execute(CLAIM.format(extra_type=extra_type, extra_col=extra_col))
    op.execute("REVOKE ALL ON FUNCTION claim_outbox(text, integer, integer) FROM PUBLIC")
    op.execute(f"GRANT EXECUTE ON FUNCTION claim_outbox(text, integer, integer) TO {APP_ROLE}")


def upgrade() -> None:
    op.execute("ALTER TABLE outbox ADD COLUMN trace_context text CHECK (length(trace_context) <= 64)")
    _replace(", trace_context text", ", o.trace_context")


def downgrade() -> None:
    _replace("", "")
    op.execute("ALTER TABLE outbox DROP COLUMN IF EXISTS trace_context")
