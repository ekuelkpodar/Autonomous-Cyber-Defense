"""Indexes for reading AI events by time, by kind and by agent.

A sweep of the AI reads on a tenant with 1,000,000 AI events found three that read every event of the tenant: the
rule evaluation (1.9 s), the baselines (1.8 s) and the provider view (0.9 s). Each asked for a time window, a kind of
event or an agent's first event, and no index started with any of those.

Revision ID: 0044
Revises: 0043
"""
from alembic import op

revision = "0044"
down_revision = "0043"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX ai_events_time ON ai_events (tenant_id, occurred_at, event_id)")
    op.execute("CREATE INDEX ai_events_type_time ON ai_events (tenant_id, event_type, occurred_at)")
    op.execute("CREATE INDEX ai_events_agent_time ON ai_events (tenant_id, agent_ref, occurred_at) WHERE agent_ref IS NOT NULL")
    op.execute("CREATE INDEX ai_events_provider_time ON ai_events (tenant_id, occurred_at) WHERE body ? 'provider_ref'")


def downgrade() -> None:
    for name in ("ai_events_provider_time", "ai_events_agent_time", "ai_events_type_time", "ai_events_time"):
        op.execute(f"DROP INDEX {name}")
