"""Rebuild the Neo4j graph projection for every tenant (or one, with --tenant <slug>) from the
PostgreSQL source tables. Safe to run at any time: the projection is derived data."""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402
from packages.graph.projection import clear_tenant, project_tenant, reconcile  # noqa: E402

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("--tenant")
args = ap.parse_args()
s = get_settings()
with get_engine(s.database_admin_url).connect() as c:
    tenants = [t for t in rows(c, "SELECT id, slug FROM tenants ORDER BY slug") if args.tenant in (None, t["slug"])]
ok = True
for t in tenants:
    clear_tenant(str(t["id"]))
    with tenant_conn(get_engine(s.database_url), str(t["id"])) as c:
        stats = project_tenant(c, str(t["id"]))
        consistent = reconcile(c, str(t["id"]))["consistent"]
    ok = ok and consistent
    print(f"[{t['slug']}] nodes={stats['nodes']} edges={stats['edges']} consistent={consistent}")
sys.exit(0 if ok else 1)
