"""Indexes for the per-source figures of AI events, so that the read is bounded instead of a whole-table aggregate.

Measured on a tenant with 1,000,000 AI events: the overview took over a second because collector coverage grouped
every event by source. The read now takes the newest events of each source through these indexes.

The table's statistics are also refreshed sooner (after 2% of its rows changed instead of the default 10%): right after
a tenant's first large load into a table that already holds other tenants, the planner took that tenant for nearly empty
and chose a plan that read all of its events (about 200 ms at 100,000 events) until the statistics caught up.

Revision ID: 0043
Revises: 0042
"""
from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX ai_events_source_time ON ai_events (tenant_id, source_id, occurred_at DESC)")
    op.execute("CREATE INDEX ai_events_heartbeat ON ai_events (tenant_id, source_id, occurred_at DESC) WHERE event_type = 'sensor.heartbeat'")
    op.execute("ALTER TABLE ai_events SET (autovacuum_analyze_scale_factor = 0.02)")


def downgrade() -> None:
    op.execute("ALTER TABLE ai_events RESET (autovacuum_analyze_scale_factor)")
    op.execute("DROP INDEX ai_events_heartbeat")
    op.execute("DROP INDEX ai_events_source_time")
