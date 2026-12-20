"""Measure the AI authorization path on a scratch database. One machine, one run: a measurement, not a guarantee.

It creates its own synthetic tenant (`aiperf-<random>`), seeds the freight scenario and calls the application
in-process (routing, auth, RLS session, middleware; no network hop, no TLS). It measures:

* `POST /ai/decisions` in SHADOW for an allowed request and for a denied request that records an alert, with one
  client and with several concurrent clients;
* one read-only rule evaluation and one what-if on that tenant.

Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database. Usage:
    python scripts/ai_perf.py [--samples 600] [--warmup 50] [--concurrency 8] [--out var/ai_perf.json]
"""
import argparse
import json
import os
import platform
import statistics
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["ACIP_AI_GATEWAY_MODE"] = "SHADOW"

from fastapi.testclient import TestClient  # noqa: E402

from apps.api.main import app  # noqa: E402
from apps.api.settings import get_settings  # noqa: E402
from packages.aigov import demo  # noqa: E402
from packages.core.db import get_engine, scalar, tenant_conn  # noqa: E402
from packages.core.provision import ensure_tenant, ensure_user  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--samples", type=int, default=600)
ap.add_argument("--warmup", type=int, default=50)
ap.add_argument("--concurrency", type=int, default=8)
ap.add_argument("--out")
args = ap.parse_args()

s = get_settings()
admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
slug = f"aiperf-{uuid.uuid4().hex[:8]}"
tid = ensure_tenant(admin, slug, "AI performance measurement (synthetic)", is_demo=True)
uid = ensure_user(admin, tid, f"analyst@{slug}.example", "analyst", "analyst")
with tenant_conn(appdb, tid) as c:
    demo.seed_freight(c, tid, uid, "SHADOW")

client = TestClient(app)
tok = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"analyst@{slug}.example"}).json()["token"]
H = {"Authorization": f"Bearer {tok}"}
CASES = {c: body for c, body, _ in demo.proposals()}
ALLOW = CASES["authorized load read"]
DENY = next(body for c, body, expected in demo.proposals() if expected == "DENY" and body.get("destination_ref"))


def call(body: dict, n: int) -> tuple[float, str, bool]:
    # A new run per call, so a denied request records its own alert instead of joining an earlier one.
    b = {**body, "request_id": f"perf-{uuid.uuid4().hex[:12]}", "run_id": f"perf-run-{n}-{uuid.uuid4().hex[:6]}"}
    t = time.perf_counter()
    r = client.post("/api/v1/ai/decisions", headers=H, json=b)
    ms = (time.perf_counter() - t) * 1000
    assert r.status_code in (200, 201), r.text[:300]
    return ms, r.json()["outcome"], bool(r.json().get("alert_id"))


def summary(ms: list[float]) -> dict:
    q = statistics.quantiles(ms, n=100)
    return {"samples": len(ms), "p50_ms": round(q[49], 1), "p95_ms": round(q[94], 1), "p99_ms": round(q[98], 1), "max_ms": round(max(ms), 1)}


def measure(body: dict, workers: int) -> dict:
    for i in range(args.warmup):
        call(body, i)
    t = time.perf_counter()
    if workers == 1:
        got = [call(body, i) for i in range(args.samples)]
    else:
        with ThreadPoolExecutor(workers) as pool:
            got = list(pool.map(lambda i: call(body, i), range(args.samples)))
    wall = time.perf_counter() - t
    return {**summary([g[0] for g in got]), "outcomes": sorted({g[1] for g in got}), "alerts_recorded": sum(g[2] for g in got),
            "clients": workers, "requests_per_s": round(len(got) / wall, 1)}


def once(path: str, method: str = "GET", body: dict | None = None) -> float:
    t = time.perf_counter()
    r = client.request(method, f"/api/v1{path}", headers=H, json=body)
    assert r.status_code in (200, 201), r.text[:300]
    return round((time.perf_counter() - t) * 1000, 1)


result = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "tenant": slug, "mode": "SHADOW",
          "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()},
          "warmup": args.warmup, "decisions": {}}
for name, body in (("allowed", ALLOW), ("denied_with_alert", DENY)):
    for workers in (1, args.concurrency):
        result["decisions"][f"{name}_{workers}_clients"] = measure(body, workers)
        print(name, workers, result["decisions"][f"{name}_{workers}_clients"])
with tenant_conn(appdb, tid) as c:
    result["rows"] = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("ai_decisions", "alerts", "audit_log")}
result["single_calls_ms"] = {
    "rules_evaluate_24h": once("/ai/rules/evaluate?hours=24"),
    "what_if_paused_agent": once("/ai/simulations", "POST", {"scenario": {"kind": "paused_agent", "ref": "dispatch-assistant"}}),
    "dependencies": once("/ai/dependencies")}
result["not_measured"] = ["LOCAL_ENFORCE", "a network hop or TLS", "a tenant with a large inventory", "event import throughput",
                          "precision and recall (no labelled data exists)"]
print(json.dumps(result["single_calls_ms"]), json.dumps(result["rows"]))
if args.out:
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=1))
