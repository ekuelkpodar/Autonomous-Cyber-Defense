"""Index every foreign-key column that had no index leading with it.

Referential checks run once per deleted (or re-keyed) parent row and cannot use an index that
leads with tenant_id, so without these a delete of N parent rows scanned each child table N times:
removing a 12,000-asset demo tenant took more than five minutes. They also serve the per-asset and
per-incident lookups the API makes.
"""
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

FK_COLUMNS = [
    ("vulnerability_findings", "vulnerability_id"), ("asset_services", "asset_id"), ("identity_assets", "asset_id"),
    ("software_components", "asset_id"), ("vulnerability_findings", "asset_id"), ("events", "asset_id"),
    ("alerts", "asset_id"), ("risk_assessments", "asset_id"), ("control_assets", "asset_id"),
    ("asset_services", "service_id"), ("service_dependencies", "service_id"), ("service_dependencies", "depends_on_id"),
    ("identity_assets", "identity_id"), ("vulnerability_findings", "component_id"), ("alerts", "finding_id"),
    ("risk_assessments", "finding_id"), ("alert_events", "event_id"), ("alert_events", "alert_id"),
    ("incident_alerts", "alert_id"), ("alert_labels", "alert_id"), ("incident_alerts", "incident_id"),
    ("incident_timeline", "incident_id"), ("evidence", "incident_id"), ("action_plans", "incident_id"),
    ("agent_runs", "incident_id"), ("exports", "incident_id"), ("control_evidence", "evidence_id"),
    ("plan_reviews", "plan_id"), ("obligation_controls", "control_id"), ("control_evidence", "control_id"),
    ("control_exceptions", "control_id"), ("control_assets", "control_id"), ("obligation_controls", "obligation_id"),
    ("technique_countermeasures", "countermeasure_id"),
]


def upgrade() -> None:
    for table, column in FK_COLUMNS:
        op.execute(f"CREATE INDEX IF NOT EXISTS fk_{table}_{column} ON {table} ({column})")


def downgrade() -> None:
    for table, column in FK_COLUMNS:
        op.execute(f"DROP INDEX IF EXISTS fk_{table}_{column}")
