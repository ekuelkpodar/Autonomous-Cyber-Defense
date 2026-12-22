"""Measure the AI authorization path on a scratch database. One machine, one run: a measurement, not a guarantee.

It creates its own synthetic tenants (`aiperf-<random>-<n>`), seeds the freight scenario in each and calls the
application in-process (routing, auth, RLS session, middleware; no network hop, no TLS). It measures
`POST /ai/decisions` in SHADOW for an allowed request and for a denied request that records an alert, in several
layouts, so that the effect of concurrency can be told apart from the effect of one Python process:

* one client;
* N threads in one process, one tenant;
* N processes (each with its own application instance), one tenant;
* N processes, N tenants.

Every decision appends to its tenant's audit chain, and appends to one chain are ordered one after another. If the
"N processes, one tenant" row is slow and the "N processes, N tenants" row is not, that ordering is the limit.

Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database. Usage:
    python scripts/ai_perf.py [--samples 600] [--warmup 50] [--concurrency 8] [--out var/ai_perf.json]
"""
import argparse
import json
import multiprocessing as mp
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


def bodies() -> dict[str, dict]:
    from packages.aigov import demo
    cases = demo.proposals()
    return {"allowed": next(b for c, b, _ in cases if c == "authorized load read"),
            "denied_with_alert": next(b for _, b, expected in cases if expected == "DENY" and b.get("destination_ref"))}


def make_client(slug: str):
    from fastapi.testclient import TestClient

    from apps.api.main import app
    client = TestClient(app)
    tok = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"analyst@{slug}.example"}).json()["token"]
    return client, {"Authorization": f"Bearer {tok}"}


def call(client, headers: dict, body: dict) -> tuple[float, str, bool]:
    # A new run per call, so a denied request records its own alert instead of joining an earlier one.
    b = {**body, "request_id": f"perf-{uuid.uuid4().hex[:12]}", "run_id": f"perf-run-{uuid.uuid4().hex[:10]}"}
    t = time.perf_counter()
    r = client.post("/api/v1/ai/decisions", headers=headers, json=b)
    ms = (time.perf_counter() - t) * 1000
    assert r.status_code in (200, 201), r.text[:300]
    return ms, r.json()["outcome"], bool(r.json().get("alert_id"))


def worker(slug: str, body: dict, warmup: int, samples: int, ready, go, out) -> None:
    """One process: its own application instance and database connections."""
    client, headers = make_client(slug)
    for _ in range(warmup):
        call(client, headers, body)
    ready.put(1)
    go.wait()
    t = time.perf_counter()
    got = [call(client, headers, body) for _ in range(samples)]
    out.put((got, time.perf_counter() - t))


def summary(got: list[tuple[float, str, bool]], wall: float, **layout) -> dict:
    ms = [g[0] for g in got]
    q = statistics.quantiles(ms, n=100)
    return {**layout, "samples": len(ms), "p50_ms": round(q[49], 1), "p95_ms": round(q[94], 1), "p99_ms": round(q[98], 1),
            "max_ms": round(max(ms), 1), "requests_per_s": round(len(ms) / wall, 1), "outcomes": sorted({g[1] for g in got}),
            "alerts_recorded": sum(g[2] for g in got)}


def threads(slug: str, body: dict, n: int, warmup: int, samples: int) -> dict:
    client, headers = make_client(slug)
    for _ in range(warmup):
        call(client, headers, body)
    t = time.perf_counter()
    if n == 1:
        got = [call(client, headers, body) for _ in range(samples)]
    else:
        with ThreadPoolExecutor(n) as pool:
            got = list(pool.map(lambda _: call(client, headers, body), range(samples)))
    return summary(got, time.perf_counter() - t, layout=f"{n} thread(s), 1 process", clients=n, tenants=1)


def processes(slugs: list[str], body: dict, n: int, warmup: int, samples: int) -> dict:
    ctx = mp.get_context("spawn")
    ready, go, out = ctx.Queue(), ctx.Event(), ctx.Queue()
    each = samples // n
    procs = [ctx.Process(target=worker, args=(slugs[i % len(slugs)], body, max(5, warmup // n), each, ready, go, out)) for i in range(n)]
    for p in procs:
        p.start()
    for _ in procs:
        ready.get(timeout=300)
    t = time.perf_counter()
    go.set()
    results = [out.get(timeout=600) for _ in procs]
    wall = time.perf_counter() - t
    for p in procs:
        p.join()
    return summary([g for got, _ in results for g in got], wall, layout=f"{n} processes", clients=n, tenants=len(set(slugs)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=600)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--out")
    args = ap.parse_args()

    from apps.api.settings import get_settings
    from packages.aigov import demo
    from packages.core.db import get_engine, scalar, tenant_conn
    from packages.core.provision import ensure_tenant, ensure_user

    s = get_settings()
    admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
    run, n, slugs, tids = uuid.uuid4().hex[:8], args.concurrency, [], []
    for i in range(n):
        slug = f"aiperf-{run}-{i}"
        tid = ensure_tenant(admin, slug, "AI performance measurement (synthetic)", is_demo=True)
        uid = ensure_user(admin, tid, f"analyst@{slug}.example", "analyst", "analyst")
        with tenant_conn(appdb, tid) as c:
            demo.seed_freight(c, tid, uid, "SHADOW")
        slugs.append(slug)
        tids.append(tid)

    result: dict = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "mode": "SHADOW", "warmup": args.warmup,
                    "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()},
                    "decisions": {}}
    for name, body in bodies().items():
        rows = [threads(slugs[0], body, 1, args.warmup, args.samples), threads(slugs[0], body, n, args.warmup, args.samples),
                processes(slugs[:1], body, n, args.warmup, args.samples), processes(slugs, body, n, args.warmup, args.samples)]
        result["decisions"][name] = rows
        for r in rows:
            print(f"{name:18} {r['layout']:24} tenants={r['tenants']} p50={r['p50_ms']} p95={r['p95_ms']} p99={r['p99_ms']} "
                  f"max={r['max_ms']} rps={r['requests_per_s']} alerts={r['alerts_recorded']}")

    client, headers = make_client(slugs[0])

    def once(path: str, method: str = "GET", body: dict | None = None) -> float:
        t = time.perf_counter()
        r = client.request(method, f"/api/v1{path}", headers=headers, json=body)
        assert r.status_code in (200, 201), r.text[:300]
        return round((time.perf_counter() - t) * 1000, 1)

    with tenant_conn(appdb, tids[0]) as c:
        result["rows_first_tenant"] = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("ai_decisions", "alerts", "audit_log")}
    result["single_calls_ms"] = {
        "rules_evaluate_24h": once("/ai/rules/evaluate?hours=24"),
        "what_if_paused_agent": once("/ai/simulations", "POST", {"scenario": {"kind": "paused_agent", "ref": "dispatch-assistant"}}),
        "dependencies": once("/ai/dependencies")}
    result["not_measured"] = ["LOCAL_ENFORCE", "a network hop or TLS", "a tenant with a large inventory",
                              "event import throughput (see scripts/ai_intake_perf.py)",
                              "precision and recall (no labelled data exists)"]
    print(json.dumps(result["single_calls_ms"]), json.dumps(result["rows_first_tenant"]))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
