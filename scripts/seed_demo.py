"""Seed two isolated demo tenants with explicitly synthetic data, through the same code paths
the API uses. Idempotent. Usage: python scripts/seed_demo.py [--reset]"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.connectors.feeds import FEED_IDS, get_connector, sync_feed  # noqa: E402
from packages.connectors.ingest import import_events, import_inventory  # noqa: E402
from packages.core.db import get_engine, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user, reset_demo_tenant  # noqa: E402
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


def main(reset: bool = False) -> None:
    s = get_settings()
    admin, app = get_engine(s.database_admin_url), get_engine(s.database_url)
    for slug, (name, sector, inv, events) in TENANTS.items():
        if reset:
            reset_demo_tenant(admin, slug)
        tid = ensure_tenant(admin, slug, name, sector, is_demo=True)
        for local, role in USERS:
            ensure_user(admin, tid, f"{local}@{slug}.example", f"{local.title()} ({slug}, synthetic)", role)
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
    print("outbox messages processed:", drain(app))
    print("Dev logins: <role>@<tenant>.example, e.g. analyst@demo-a.example (tenant demo-a)")


if __name__ == "__main__":
    main("--reset" in sys.argv)
