"""Tenant and user provisioning. Runs with the OWNER connection (never the API request path)."""
from typing import Any

from sqlalchemy import Engine

from packages.core.db import one, scalar


def ensure_tenant(admin: Engine, slug: str, name: str, sector: str = "information_technology",
                  is_demo: bool = False) -> str:
    with admin.begin() as conn:
        tid = scalar(conn, """INSERT INTO tenants (slug, name, sector, is_demo) VALUES (:s, :n, :sec, :d)
                              ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name RETURNING id""",
                     s=slug, n=name, sec=sector, d=is_demo)
    return str(tid)


def ensure_user(admin: Engine, tenant_id: str, email: str, display_name: str, role: str) -> str:
    with admin.begin() as conn:
        scalar(conn, "SELECT set_config('app.tenant_id', :t, true)", t=tenant_id)
        row: dict[str, Any] | None = one(conn, """
            INSERT INTO users (tenant_id, email, display_name, role) VALUES (:t, :e, :n, :r)
            ON CONFLICT (tenant_id, email) DO UPDATE SET display_name = EXCLUDED.display_name, role = EXCLUDED.role
            RETURNING id""", t=tenant_id, e=email, n=display_name, r=role)
    return str(row["id"]) if row else ""


TENANT_DATA_TABLES = [
    "ai_cloud_links", "ai_cloud_resources", "ai_cloud_imports",
    "ai_category_mappings", "ai_category_statements",
    "ai_containments", "ai_framework_link_reviews", "ai_document_revisions", "ai_simulations", "ai_snapshots", "ai_delegation_revisions",
    "ai_components", "ai_memory_revisions", "ai_retrieval_checks", "ai_documents",
    "ai_destination_revisions", "ai_fixture_effects", "ai_reviews", "ai_decisions", "ai_events", "ai_runs", "ai_delegations", "ai_destinations",
    "ai_resources", "ai_tools", "ai_agents",
    "ai_event_batches", "machine_credentials",
    "semantic_validation_graphs",
    "destination_rule_settings",
    "ai_intake_settings",
    "semantic_validations", "rule_change_proposals", "retention_settings", "tenant_counters", "alert_labels", "product_aliases",
    "control_countermeasures", "control_assets", "control_exceptions",
    "control_evidence", "obligation_controls", "obligations", "controls",
    "exercise_outcomes", "exercise_imports", "encryption_statements", "encryption_requirements",
    "file_classifications", "file_classification_imports", "lab_assessment_findings", "lab_assessments",
    "device_compliance_records", "device_compliance_imports",
    "firewall_approvals", "firewall_exports", "asset_baselines",
    "access_review_decisions", "provenance_subjects", "provenance_attestations", "provenance_signers",
    "vendor_assessment_sources", "vendor_assessments", "vendors", "secret_records",
    "backup_records", "code_findings", "code_scan_imports",
    "continuity_exercises", "evidence_custody",
    "exports", "agent_runs", "plan_reviews", "action_plans", "risk_scenarios", "risk_assessments", "evidence",
    "incident_timeline", "incident_alerts", "incidents", "alert_events", "alerts", "quarantine", "events",
    "import_jobs", "vulnerability_findings", "software_components", "identity_assets", "identities",
    "service_dependencies", "asset_services", "business_services", "assets",
    "outbox", "connector_state", "audit_log",
]


def reset_demo_tenant(admin: Engine, slug: str) -> bool:
    """Delete all data of ONE tenant, and only if it is flagged is_demo. Other tenants are untouched."""
    with admin.begin() as conn:
        t = one(conn, "SELECT id, is_demo FROM tenants WHERE slug = :s", s=slug)
        if not t:
            return False
        if not t["is_demo"]:
            raise RuntimeError(f"tenant {slug} is not a demo tenant; refusing to reset")
        scalar(conn, "SELECT set_config('app.tenant_id', :t, true)", t=str(t["id"]))
        if scalar(conn, "SELECT legal_hold FROM retention_settings WHERE tenant_id = :t", t=t["id"]):
            raise RuntimeError(f"tenant {slug} is under legal hold; release the hold before resetting it")
        for table in TENANT_DATA_TABLES:
            conn.exec_driver_sql(f"DELETE FROM {table} WHERE tenant_id = %s", (t["id"],))  # noqa: S608
    # The Neo4j projection is derived data: remove it once the source rows are gone.
    from packages.graph.projection import clear_tenant
    clear_tenant(str(t["id"]))
    return True
