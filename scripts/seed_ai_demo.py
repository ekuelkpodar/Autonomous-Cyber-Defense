"""Seed the synthetic freight-dispatcher scenario into two isolated demo tenants (freight-a, freight-b).

Idempotent, and it only adds: it creates the two tenants if they are missing and loads only records that are not
there yet. It touches no other tenant. Everything it loads is synthetic and labelled so.

Decisions are recorded only when ACIP_AI_GATEWAY_MODE is SHADOW or LOCAL_ENFORCE; in OBSERVE (the default) only the
inventory and the reported events are loaded. Usage: python scripts/seed_ai_demo.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.aigov.demo import seed_freight  # noqa: E402
from packages.core.db import get_engine, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user  # noqa: E402
from workers.outbox import drain  # noqa: E402

TENANTS = {"freight-a": "Freight Demo A (synthetic dispatcher scenario)", "freight-b": "Freight Demo B (synthetic dispatcher scenario)"}
USERS = [("analyst", "analyst"), ("approver", "approver"), ("admin", "tenant_admin"), ("auditor", "auditor"), ("viewer", "viewer")]


def main() -> None:
    s = get_settings()
    admin, app = get_engine(s.database_admin_url), get_engine(s.database_url)
    for slug, name in TENANTS.items():
        tid = ensure_tenant(admin, slug, name, "transportation_systems", is_demo=True)
        users = {role: ensure_user(admin, tid, f"{local}@{slug}.example", f"{local.title()} ({slug}, synthetic)", role) for local, role in USERS}
        with tenant_conn(app, tid) as conn:
            r = seed_freight(conn, tid, users["analyst"], s.ai_gateway_mode)
        print(f"[{slug}] mode {r['mode']}: inventory accepted={r['inventory']['accepted']}, "
              f"AI events accepted={r['events']['accepted']} duplicates={r['events']['duplicates']}")
        for d in r["decisions"]:
            mark = "as expected" if d["outcome"] == d["expected"] else f"EXPECTED {d['expected']}"
            print(f"[{slug}]   {d['request_id']:6} {d['outcome']:15} {d['reason']:45} {d['case']} ({mark})")
        if r["mode"] == "OBSERVE":
            print(f"[{slug}]   no decisions: OBSERVE mode records events only. Set ACIP_AI_GATEWAY_MODE=SHADOW or LOCAL_ENFORCE.")
        if any(d["outcome"] != d["expected"] for d in r["decisions"]):
            raise SystemExit("A seeded case did not produce its documented outcome.")
    print("outbox messages processed:", drain(app))
    print("Sign in as analyst@freight-a.example (tenant freight-a) and open AI activity.")


if __name__ == "__main__":
    main()
