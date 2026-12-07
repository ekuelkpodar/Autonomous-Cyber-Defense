"""Concurrent load test over real HTTP.

Starts the API as its own process (one uvicorn process with the inline worker, as in the Compose
stack) against whatever database ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL point at, picks the
tenant with the most assets (or --tenant), and drives it with N concurrent clients for a fixed
time per concurrency level. Use a scratch database that already holds a generated tenant
(scripts/perf_baseline.py creates one).

    .venv/bin/python scripts/load_test.py --levels 1,8,32 --seconds 30 --out var/load.json

What it measures: latency and throughput of a read mix, with a small share of event imports that
make the background worker run detection and graph projection beside the traffic. What it does
not: the clients run on the same machine as the server and the databases and compete with them
for CPU; there is one API process; nothing here is a capacity guarantee.
"""
import argparse
import json
import os
import platform
import random
import statistics
import subprocess  # noqa: S404 - starts this repository's own API server
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("ACIP_ENV", "test")

from apps.api.settings import get_settings  # noqa: E402
from packages.core.db import get_engine, rows, tenant_conn  # noqa: E402
from packages.core.provision import ensure_user  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def pct(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(len(ordered) * p))], 1)


def summarize(samples: list[tuple[str, float, int]], seconds: float) -> dict[str, Any]:
    """samples: (request name, latency ms, HTTP status; 0 = transport error)."""
    def stats(group: list[tuple[str, float, int]]) -> dict[str, Any]:
        lat = [s[1] for s in group]
        return {"requests": len(group), "errors": sum(1 for s in group if not 200 <= s[2] < 300),
                "p50_ms": pct(lat, 0.50), "p95_ms": pct(lat, 0.95), "p99_ms": pct(lat, 0.99), "max_ms": round(max(lat), 1),
                "mean_ms": round(statistics.fmean(lat), 1)}
    if not samples:
        return {"requests": 0, "errors": 0, "requests_per_second": 0.0, "by_request": {}}
    names = sorted({s[0] for s in samples})
    return {**stats(samples), "requests_per_second": round(len(samples) / seconds, 1),
            "status_counts": {str(k): sum(1 for s in samples if s[2] == k) for k in sorted({s[2] for s in samples})},
            "by_request": {n: stats([s for s in samples if s[0] == n]) for n in names}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--levels", default="1,8,32", help="comma-separated numbers of concurrent clients")
    ap.add_argument("--seconds", type=float, default=30.0, help="measured time per level")
    ap.add_argument("--write-share", type=float, default=0.02, help="share of requests that import events")
    ap.add_argument("--tenant", help="tenant slug (default: the tenant with the most assets)")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--api-processes", type=int, default=1, help="uvicorn worker processes (the Compose stack runs one)")
    ap.add_argument("--out")
    args = ap.parse_args(argv)
    s = get_settings()
    admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
    with admin.connect() as c:
        tenants = rows(c, "SELECT id, slug FROM tenants ORDER BY created_at")
    sized = []
    for t in tenants:
        with tenant_conn(appdb, str(t["id"])) as c:
            n = rows(c, "SELECT count(*) AS n FROM assets")[0]["n"]
        sized.append((n, t["slug"], str(t["id"])))
    chosen = [x for x in sized if x[1] == args.tenant] if args.tenant else sorted(sized, reverse=True)[:1]
    if not chosen or chosen[0][0] == 0:
        print("no tenant with assets found; create one with scripts/perf_baseline.py", file=sys.stderr)
        return 2
    n_assets, slug, tid = chosen[0]
    email = f"load@{slug}.example"
    ensure_user(admin, tid, email, "load test", "analyst")
    with tenant_conn(appdb, tid) as c:
        sample_assets = rows(c, "SELECT id, external_id FROM assets ORDER BY external_id LIMIT 200")
        dataset = {k: rows(c, f"SELECT count(*) AS n FROM {k}")[0]["n"]  # noqa: S608 - fixed table names
                   for k in ("assets", "events", "alerts", "vulnerability_findings", "software_components")}

    base = f"http://127.0.0.1:{args.port}"
    env = {**os.environ, "ACIP_INLINE_WORKER": "true", "ACIP_RATE_LIMIT_PER_MINUTE": "100000000"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "apps.api.main:app", "--host", "127.0.0.1",  # noqa: S603
                               "--port", str(args.port), "--log-level", "warning",
                               "--workers", str(args.api_processes)], cwd=ROOT, env=env)
    result: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()},
        "server": f"{args.api_processes} uvicorn process(es), inline worker on in each, loopback HTTP; clients on the same machine",
        "tenant_rows": dataset, "seconds_per_level": args.seconds, "write_share": args.write_share, "levels": {}}
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{base}/api/v1/health/ready", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            print("server did not become ready", file=sys.stderr)
            return 2
        token = httpx.post(f"{base}/api/v1/auth/dev-login", json={"tenant": slug, "email": email}, timeout=10).json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        reads = [("GET /overview", "/overview", None, 2), ("GET /assets", "/assets", None, 4),
                 ("GET /assets?q=", "/assets", {"q": "web"}, 2), ("GET /events", "/events", None, 3),
                 ("GET /events?q=", "/events", {"q": "failure"}, 1), ("GET /alerts", "/alerts", None, 4),
                 ("GET /findings", "/findings", None, 3), ("GET /risk/assessments", "/risk/assessments", None, 2),
                 ("GET /graph/neighborhood (2 hops)", "/graph/neighborhood", "asset", 2)]
        weighted = [r for r in reads for _ in range(r[3])]

        def worker(seed: int, stop_at: float, out: list[tuple[str, float, int]]) -> None:
            rnd = random.Random(seed)  # noqa: S311 - reproducible load, not security
            with httpx.Client(base_url=f"{base}/api/v1", headers=headers, timeout=60) as client:
                while time.monotonic() < stop_at:
                    if rnd.random() < args.write_share:
                        asset = rnd.choice(sample_assets)
                        now = datetime.now(UTC) - timedelta(seconds=rnd.randint(0, 3000))
                        events = [{"schema_version": "1.0", "event_id": f"load-{uuid.uuid4().hex}", "source": "load-test",
                                   "tenant_id": slug, "observed_at": (now + timedelta(seconds=i)).isoformat().replace("+00:00", "Z"),
                                   "event_class": "authentication", "outcome": rnd.choice(["success", "failure"]),
                                   "asset_external_id": asset["external_id"], "severity": "low",
                                   "evidence_ref": f"load://{uuid.uuid4().hex[:8]}", "classification": "synthetic",
                                   "attributes": {}} for i in range(20)]
                        name, call = "POST /imports/events (20 events)", lambda ev=events: client.post("/imports/events", json={"events": ev})
                    else:
                        name, path, params, _ = rnd.choice(weighted)
                        if params == "asset":
                            params = {"node_key": f"Asset:{rnd.choice(sample_assets)['id']}", "hops": 2}
                        call = lambda p=path, q=params: client.get(p, params=q)  # noqa: E731
                    t0 = time.perf_counter()
                    try:
                        status = call().status_code
                    except httpx.HTTPError:
                        status = 0
                    out.append((name, (time.perf_counter() - t0) * 1000, status))

        worker(0, time.monotonic() + 3, [])     # warm-up, discarded
        for level in [int(x) for x in args.levels.split(",")]:
            buckets: list[list[tuple[str, float, int]]] = [[] for _ in range(level)]
            stop_at = time.monotonic() + args.seconds
            threads = [threading.Thread(target=worker, args=(1000 * level + i, stop_at, buckets[i])) for i in range(level)]
            t0 = time.monotonic()
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            elapsed = time.monotonic() - t0
            result["levels"][str(level)] = summarize([x for b in buckets for x in b], elapsed)
            lv = result["levels"][str(level)]
            print(f"clients={level}: {lv['requests']} requests, {lv['requests_per_second']}/s, "
                  f"p50 {lv.get('p50_ms')} ms, p95 {lv.get('p95_ms')} ms, max {lv.get('max_ms')} ms, errors {lv['errors']}", file=sys.stderr)
        with tenant_conn(appdb, tid) as c:
            result["outbox_after"] = {r["status"]: r["n"] for r in rows(c, "SELECT status, count(*) AS n FROM outbox GROUP BY 1")}
    finally:
        server.terminate()
        server.wait(timeout=20)
    text = json.dumps(result, indent=1)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
