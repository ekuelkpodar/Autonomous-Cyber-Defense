"""Seed two isolated demo tenants with explicitly synthetic data, through the same code paths
the API uses. Idempotent. Usage: python scripts/seed_demo.py [--reset]"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from datetime import UTC, datetime, timedelta  # noqa: E402

from apps.api.settings import get_settings  # noqa: E402
from packages.compliance import service as compliance  # noqa: E402
from packages.connectors.feeds import FEED_IDS, get_connector, sync_feed  # noqa: E402
from packages.connectors.ingest import import_events, import_inventory  # noqa: E402
from packages.core.cases import register_evidence  # noqa: E402
from packages.core.db import get_engine, scalar, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user, reset_demo_tenant  # noqa: E402
from packages.domain.contracts import ComplianceImport, ControlEvidenceLink, EvidenceCreate, ReviewDecision  # noqa: E402
from workers.outbox import drain  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TENANTS = {
    "demo-a": ("Demo Tenant A (synthetic IT environment)", "information_technology",
               "demo_a_inventory.json", "demo_a_events.json"),
    "demo-b": ("Demo Tenant B (synthetic, includes an observation-only OT asset)", "critical_manufacturing",
               "demo_b_inventory.json", None),
}
USERS = [("analyst", "analyst"), ("approver", "approver"), ("admin", "tenant_admin"),
         ("auditor", "auditor"), ("viewer", "viewer")]


def seed_compliance(conn, tid: str, slug: str, users: dict[str, str], artifacts_dir: str) -> None:
    """Synthetic catalog for both tenants. Tenant A also gets three synthetic evidence records so the
    page shows a pass, an expired control and an item awaiting review. All of it is labelled synthetic."""
    catalog = json.loads((ROOT / "fixtures/synthetic/demo_compliance.json").read_text())
    r = compliance.import_catalog(conn, tid, None, ComplianceImport.model_validate(catalog))
    print(f"[{slug}] control catalog: {r['controls']['created']} controls, {r['obligations']['created']} obligations created")
    if slug != "demo-a" or scalar(conn, "SELECT count(*) FROM control_evidence"):
        return
    refs = {c["control_ref"]: str(c["id"]) for c in compliance.list_controls(conn)}
    now = datetime.now(UTC)
    assets = [str(a) for a in conn.exec_driver_sql("SELECT id FROM assets").scalars()]
    for ref in ("SB-04", "SB-05"):
        compliance.set_control_assets(conn, tid, users["analyst"], refs[ref], assets)
    for ref, text, valid, accept in (
            ("SB-05", "Synthetic record: restore test completed and verified.", now + timedelta(days=90), True),
            ("SB-04", "Synthetic record: event retention setting checked.", now - timedelta(days=30), True),
            ("SB-03", "Synthetic record: administrative sign-in configuration export.", now + timedelta(days=180), False)):
        ev = register_evidence(conn, tid, users["analyst"], EvidenceCreate(
            content_text=text, classification="synthetic", description=text, valid_until=valid), artifacts_dir)
        link = compliance.link_evidence(conn, tid, users["analyst"], refs[ref],
                                        ControlEvidenceLink(evidence_id=str(ev["id"]), result="pass"))
        if accept:
            compliance.review_link(conn, tid, users["approver"], str(link["id"]), ReviewDecision(decision="accept"))


def main(reset: bool = False) -> None:
    s = get_settings()
    admin, app = get_engine(s.database_admin_url), get_engine(s.database_url)
    for slug, (name, sector, inv, events) in TENANTS.items():
        if reset:
            reset_demo_tenant(admin, slug)
        tid = ensure_tenant(admin, slug, name, sector, is_demo=True)
        users = {role: ensure_user(admin, tid, f"{local}@{slug}.example", f"{local.title()} ({slug}, synthetic)", role)
                 for local, role in USERS}
        with tenant_conn(app, tid) as conn:
            for cid in FEED_IDS:
                r = sync_feed(conn, tid, get_connector(cid))
                print(f"[{slug}] feed {cid}: {r['status']}")
            job = import_inventory(conn, tid, None, json.loads((ROOT / "fixtures/synthetic" / inv).read_text()))
            print(f"[{slug}] inventory: accepted={job['accepted']} quarantined={job['quarantined']}")
            if events:
                batch = json.loads((ROOT / "fixtures/synthetic" / events).read_text())["events"]
                job = import_events(conn, tid, slug, None, batch)
                print(f"[{slug}] events: accepted={job['accepted']} duplicates={job['duplicates']} "
                      f"quarantined={job['quarantined']}")
            seed_compliance(conn, tid, slug, users, s.artifacts_dir)
    print("outbox messages processed:", drain(app))
    print("Dev logins: <role>@<tenant>.example, e.g. analyst@demo-a.example (tenant demo-a)")


if __name__ == "__main__":
    main("--reset" in sys.argv)
