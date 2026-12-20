"""Create two fresh, empty tenants for the browser test and write tenant-specific fixture copies.
Prints JSON with the slugs and file paths. Uses whatever database ACIP_DATABASE_* points at."""
import json
import sys
import tempfile
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.aigov.demo import seed_freight  # noqa: E402
from packages.connectors.feeds import SyntheticAdvisoryConnector, get_connector, sync_feed  # noqa: E402
from packages.core.db import get_engine, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
s = get_settings()
admin, app = get_engine(s.database_admin_url), get_engine(s.database_url)
out = {}
tmp = Path(tempfile.mkdtemp(prefix="acip-e2e-"))
for key in ("a", "b"):
    slug = f"e2e-{key}-{uuid.uuid4().hex[:6]}"
    tid = ensure_tenant(admin, slug, f"E2E tenant {key.upper()}", is_demo=True)
    for local, role in (("analyst", "analyst"), ("approver", "approver"), ("auditor", "auditor"), ("tenant_admin", "tenant_admin")):
        ensure_user(admin, tid, f"{local}@{slug}.example", local, role)
    with tenant_conn(app, tid) as conn:
        sync_feed(conn, tid, SyntheticAdvisoryConnector())
        for cid in ("mitre-attack", "mitre-d3fend"):
            sync_feed(conn, tid, get_connector(cid))
    out[key] = slug
# A third tenant holds the synthetic freight-agent scenario, so the first two keep their exact counts.
slug = f"e2e-f-{uuid.uuid4().hex[:6]}"
tid = ensure_tenant(admin, slug, "E2E freight tenant", is_demo=True)
people = {role: ensure_user(admin, tid, f"{role}@{slug}.example", role, role) for role in ("analyst", "approver")}
with tenant_conn(app, tid) as conn:
    seed_freight(conn, tid, people["analyst"], "LOCAL_ENFORCE")
out["f"] = slug
events = json.loads((ROOT / "fixtures/synthetic/demo_a_events.json").read_text())
for e in events["events"]:
    e["tenant_id"] = out["a"]
(tmp / "events.json").write_text(json.dumps(events))
out["events"] = str(tmp / "events.json")
out["inventory"] = str(ROOT / "fixtures/synthetic/demo_a_inventory.json")
out["sbom"] = str(ROOT / "fixtures/synthetic/demo_web_sbom.cdx.json")
out["zeek"] = str(ROOT / "fixtures/synthetic/telemetry/zeek_notice.json")
out["compliance"] = str(ROOT / "fixtures/synthetic/demo_compliance.json")
print(json.dumps(out))
