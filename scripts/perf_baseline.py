"""Performance baseline on a generated synthetic tenant (default 10,000 assets / 100,000 events).

Everything goes through the real HTTP API (in-process ASGI client, full middleware stack) and the
real outbox worker, against whatever database ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL point at.
Use a scratch database: the script creates one new synthetic tenant per run and leaves it in place
unless --cleanup is given. Results are printed as JSON; nothing is asserted here.

    .venv/bin/python scripts/perf_baseline.py --assets 10000 --events 100000 --out var/perf.json
"""
import argparse
import json
import os
import platform
import random
import statistics
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("ACIP_ENV", "test")
os.environ["ACIP_INLINE_WORKER"] = "false"
os.environ["ACIP_RATE_LIMIT_PER_MINUTE"] = "10000000"

from fastapi.testclient import TestClient  # noqa: E402

from apps.api.main import app  # noqa: E402
from apps.api.settings import get_settings  # noqa: E402
from packages.connectors.feeds import SyntheticAdvisoryConnector, sync_feed  # noqa: E402
from packages.core.db import get_engine, scalar, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user, reset_demo_tenant  # noqa: E402
from workers.outbox import run_once  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--assets", type=int, default=10_000)
ap.add_argument("--events", type=int, default=100_000)
ap.add_argument("--samples", type=int, default=200)
ap.add_argument("--out")
ap.add_argument("--cleanup", action="store_true")
ap.add_argument("--validate", action="store_true", help="also time one background validation of the semantic view")
args = ap.parse_args()
rnd = random.Random(20261206)  # noqa: S311 - reproducible test data, not security

s = get_settings()
admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
slug = f"perf-{uuid.uuid4().hex[:8]}"
tid = ensure_tenant(admin, slug, "Performance baseline (synthetic)", is_demo=True)
ensure_user(admin, tid, f"analyst@{slug}.example", "analyst", "analyst")
ensure_user(admin, tid, f"auditor@{slug}.example", "auditor", "auditor")   # the audit endpoints need this role
with tenant_conn(appdb, tid) as c:
    sync_feed(c, tid, SyntheticAdvisoryConnector())

client = TestClient(app)
tok = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"analyst@{slug}.example"}).json()["token"]
H = {"Authorization": f"Bearer {tok}"}
HA = {"Authorization": "Bearer " + client.post("/api/v1/auth/dev-login", json={
    "tenant": slug, "email": f"auditor@{slug}.example"}).json()["token"]}
result: dict = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()},
                "dataset": {"assets": args.assets, "events": args.events}, "timings_s": {}, "latency_ms": {}}


def timed(name, fn):
    t = time.perf_counter()
    out = fn()
    result["timings_s"][name] = round(time.perf_counter() - t, 2)
    return out


def post(path, body):
    r = client.post(f"/api/v1{path}", headers=H, json=body)
    assert r.status_code == 201, r.text[:300]
    return r.json()


# ---- generate and import inventory -------------------------------------------------------------
N_SVC = max(10, args.assets // 100)
services = [{"external_id": f"svc-{i:04d}", "name": f"Service {i} (synthetic)", "criticality": rnd.randint(1, 5)}
            for i in range(N_SVC)]
deps = [{"service": f"svc-{i:04d}", "depends_on": f"svc-{rnd.randrange(i):04d}", "dependency_type": "runtime",
         "redundant": rnd.random() < 0.3, "confidence": 0.9} for i in range(1, N_SVC)]
types = ["server", "workstation", "network-device", "database", "container-host"]


def asset(i):
    return {"external_id": f"perf-asset-{i:06d}", "name": f"Perf asset {i}", "asset_type": rnd.choice(types),
            "environment": rnd.choice(["production", "staging", "development"]), "criticality": rnd.randint(1, 5),
            "internet_exposed": rnd.random() < 0.1, "tags": ["synthetic"], "services": [f"svc-{rnd.randrange(N_SVC):04d}"]}


def components(i):
    out = [{"asset": f"perf-asset-{i:06d}", "name": "Generic Runtime", "vendor": "examplecorp",
            "product": "generic_runtime", "version": f"{rnd.randint(1, 9)}.{rnd.randint(0, 20)}.{rnd.randint(0, 9)}"}]
    if i % 10 == 0:  # 10% run the synthetic product; versions 2.0-2.4 are inside the fixture advisory range
        out.append({"asset": f"perf-asset-{i:06d}", "name": "Demo Web Server", "vendor": "examplecorp",
                    "product": "demo_web_server", "version": f"2.{rnd.randint(0, 9)}.{rnd.randint(0, 4)}"})
    return out


def import_inventory():
    post("/imports/assets", {"data_label": "synthetic", "source": "synthetic-fixture:perf", "services": services,
                             "dependencies": deps})
    B = 2000
    for start in range(0, args.assets, B):
        idx = range(start, min(start + B, args.assets))
        post("/imports/assets", {"data_label": "synthetic", "source": "synthetic-fixture:perf",
                                 "assets": [asset(i) for i in idx],
                                 "components": [c for i in idx for c in components(i)]})


def drain(name):
    def go():
        n = 0
        while True:
            k = run_once(appdb)
            n += k
            if k == 0:
                return n
    return timed(name, go)


timed("import_inventory", import_inventory)
result["outbox_after_inventory"] = drain("worker_after_inventory")

# ---- generate and import events ----------------------------------------------------------------
t0 = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=6)
burst_assets = set(rnd.sample(range(args.assets), max(1, args.assets // 100)))


def event(n):
    a = rnd.randrange(args.assets)
    fail = a in burst_assets or rnd.random() < 0.02
    cls = "authentication" if fail or rnd.random() < 0.5 else rnd.choice(["process", "network", "file"])
    at = t0 + timedelta(seconds=rnd.randrange(600) if a in burst_assets else rnd.randrange(6 * 3600))
    return {"schema_version": "1.0", "event_id": f"perf-{n:07d}", "tenant_id": slug, "source": "synthetic-perf",
            "observed_at": at.isoformat(), "event_class": cls, "outcome": "failure" if fail else "success",
            "asset_external_id": f"perf-asset-{a:06d}", "severity": "low", "classification": "synthetic",
            "evidence_ref": f"synthetic://perf/{n}", "attributes": {"user": f"user{rnd.randrange(500)}"}}


def import_events():
    B = 5000
    for start in range(0, args.events, B):
        batch = [event(n) for n in range(start, min(start + B, args.events))]
        job = post("/imports/events", {"events": batch})
        assert job["accepted"] == len(batch), job


timed("import_events", import_events)
result["outbox_after_events"] = drain("worker_after_events")
result["events_per_s_import"] = round(args.events / max(result["timings_s"]["import_events"], 0.001))

with tenant_conn(appdb, tid) as c:
    result["rows"] = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in  # noqa: S608 - fixed table names
                      ("assets", "software_components", "events", "vulnerability_findings", "alerts",
                       "risk_assessments")}
    a_alert = scalar(c, "SELECT asset_id FROM alerts ORDER BY priority DESC NULLS LAST LIMIT 1")
    a_find = scalar(c, "SELECT asset_id FROM vulnerability_findings LIMIT 1")
    svc = scalar(c, "SELECT id FROM business_services ORDER BY external_id LIMIT 1")

from packages.graph.store import Q_COUNTS, get_store  # noqa: E402

graph = get_store(s).read(tid, Q_COUNTS)[0]
result["rows"].update(graph_nodes=graph["nodes"], graph_edges=graph["edges"])

# ---- idempotent re-projection (the cost paid on every later change) -----------------------------
post("/imports/assets", {"data_label": "synthetic", "source": "synthetic-fixture:perf", "assets": [asset(0)]})
result["outbox_after_one_asset_change"] = drain("worker_after_one_asset_change")

# ---- read latency ------------------------------------------------------------------------------
READS = {
    "GET /overview": ("/overview", {}),
    "GET /assets (page 1)": ("/assets", {"limit": 50}),
    "GET /assets?q=": ("/assets", {"q": "perf-asset-0042"}),
    "GET /events (page 1)": ("/events", {"limit": 50}),
    "GET /events?q=": ("/events", {"q": "user42"}),
    "GET /alerts": ("/alerts", {"limit": 50}),
    "GET /findings": ("/findings", {"limit": 50}),
    "GET /risk/assessments": ("/risk/assessments", {"limit": 50}),
    "GET /graph/neighborhood asset+alert hops=2": ("/graph/neighborhood", {"node_key": f"Asset:{a_alert}", "hops": 2}),
    "GET /graph/neighborhood asset+finding hops=3": ("/graph/neighborhood", {"node_key": f"Asset:{a_find}", "hops": 3}),
    "GET /graph/neighborhood service hops=5 limit=500": ("/graph/neighborhood",
                                                         {"node_key": f"BusinessService:{svc}", "hops": 5, "limit": 500}),
    "GET /audit (page 1)": ("/audit", {"limit": 100}),
    "GET /audit/verify": ("/audit/verify", {}),
}
for name, (path, params) in READS.items():
    H_ = HA if path.startswith("/audit") else H
    r = client.get(f"/api/v1{path}", headers=H_, params=params)
    if r.status_code != 200:
        result["latency_ms"][name] = {"error": r.status_code, "body": r.text[:200]}
        continue
    xs = []
    for _ in range(args.samples):
        t = time.perf_counter()
        client.get(f"/api/v1{path}", headers=H_, params=params)
        xs.append((time.perf_counter() - t) * 1000)
    q = statistics.quantiles(xs, n=100)
    result["latency_ms"][name] = {"p50": round(q[49], 1), "p95": round(q[94], 1), "max": round(max(xs), 1),
                                  "samples": len(xs)}
    if path == "/audit/verify":
        result["latency_ms"][name]["entries"] = r.json()["entries"]

# ---- answers from records (word matching, not indexed) ------------------------------------------
QUESTIONS = {"POST /assistant/answers (one identifier)": "perf-asset-0042",
             "POST /assistant/answers (common word)": "which production server assets have open findings",
             "POST /assistant/answers (no match)": "zzzunmatchedzzz qqqnothingqqq"}
for name, question in QUESTIONS.items():
    xs, status = [], None
    for _ in range(min(args.samples, 30)):
        t = time.perf_counter()
        r = client.post("/api/v1/assistant/answers", headers=H, json={"question": question})
        xs.append((time.perf_counter() - t) * 1000)
        status = r.json().get("status") if r.status_code == 200 else f"http {r.status_code}"
    q = statistics.quantiles(xs, n=100)
    result["latency_ms"][name] = {"p50": round(q[49], 1), "p95": round(q[94], 1), "max": round(max(xs), 1),
                                  "samples": len(xs), "outcome": status}

# ---- background validation of the semantic view --------------------------------------------------
if args.validate:
    r = client.post("/api/v1/semantic/validations", headers=H)
    assert r.status_code in (200, 201, 202), r.text[:300]
    result["outbox_after_validation_request"] = drain("background_validation")
    job = client.get("/api/v1/semantic/validations", headers=H).json()["items"][0]
    result["background_validation"] = {k: v for k, v in job.items() if k not in ("id", "tenant_id", "requested_by", "report")}
    import resource  # noqa: E402
    result["peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024)

if args.cleanup:
    reset_demo_tenant(admin, slug)
    result["cleanup"] = "tenant data deleted"
text = json.dumps(result, indent=2, default=str)
print(text)
if args.out:
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(text + "\n")
