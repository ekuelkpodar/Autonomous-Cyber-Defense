"""Measure the AI paths with a larger synthetic inventory on a scratch database. One machine, one run per tier: a
measurement, not a guarantee, and not a capacity statement.

For each tier it creates its own tenant (`aiscale-<random>-<agents>`), seeds the freight scenario, adds N synthetic
agents with one delegation each and E synthetic events (batches of 2,000 through the same functions the API uses),
then calls the application in-process (routing, auth, RLS session; no network hop, no TLS), one client, in SHADOW.

Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database. Usage:
    python scripts/ai_scale_perf.py --tiers 100:10000,1000:100000 [--samples 300] [--out var/ai_scale_perf.json]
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
os.environ["ACIP_AI_GATEWAY_MODE"] = "SHADOW"
os.environ["ACIP_RATE_LIMIT_PER_MINUTE"] = "10000000"   # the per-client request limit would otherwise end the run


def q(ms: list[float]) -> dict:
    c = statistics.quantiles(ms, n=100)
    return {"samples": len(ms), "p50_ms": round(c[49], 1), "p95_ms": round(c[94], 1), "max_ms": round(max(ms), 1)}


def timed(fn, n: int) -> dict:
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return q(out) if n >= 20 else {"samples": n, "median_ms": round(statistics.median(out), 1), "max_ms": round(max(out), 1)}


def tier(agents: int, events: int, samples: int, run: str) -> dict:
    from fastapi.testclient import TestClient

    from apps.api.main import app
    from apps.api.settings import get_settings
    from packages.aigov import demo, service
    from packages.aigov.contracts import AiInventoryImport
    from packages.core.db import get_engine, scalar, tenant_conn
    from packages.core.provision import ensure_tenant, ensure_user

    s = get_settings()
    admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
    slug = f"aiscale-{run}-{agents}"
    tid = ensure_tenant(admin, slug, "AI scale measurement (synthetic)", is_demo=True)
    uid = ensure_user(admin, tid, f"analyst@{slug}.example", "analyst", "analyst")
    ensure_user(admin, tid, f"auditor@{slug}.example", "auditor", "auditor")
    now = datetime.now(UTC)
    with tenant_conn(appdb, tid) as c:
        demo.seed_freight(c, tid, uid, "SHADOW")
    base = demo.inventory(now)
    agent0, grant0 = base["agents"][0], next(d for d in base["delegations"] if d["external_id"] == "grant-01")
    t = time.perf_counter()
    for start in range(0, agents, 500):
        ids = range(start, min(start + 500, agents))
        doc = {"data_label": "synthetic", "tools": [], "resources": [], "destinations": [],
               "agents": [{**agent0, "external_id": f"scale-agent-{i}", "name": f"Scale agent {i} (synthetic)"} for i in ids],
               "delegations": [{**grant0, "external_id": f"scale-grant-{i}", "agent": f"scale-agent-{i}", "budget_calls": 100_000} for i in ids]}
        with tenant_conn(appdb, tid) as c:
            out = service.import_inventory(c, tid, uid, AiInventoryImport.model_validate(doc))
            assert not out["rejected"], out["rejected"][:2]
    inventory_s = time.perf_counter() - t
    rnd, t, sent = random.Random(agents), time.perf_counter(), 0
    while sent < events:
        n = min(2000, events - sent)
        batch = []
        for i in range(sent, sent + n):
            a = rnd.randrange(agents)
            batch.append({"schema_version": "ai.event.v1", "event_id": f"scale-{run}-{i}", "source_id": "scale-collector-synthetic",
                          "event_type": "run.started" if i % 10 == 0 else "tool.requested",
                          "occurred_at": (now - timedelta(seconds=events - i)).isoformat(),
                          "trace_id": f"scale-trace-{i // 10}", "run_id": f"scale-run-{i // 10}", "agent_ref": f"scale-agent-{a}",
                          "task_ref": "compare-loads",
                          "delegation_ref": f"scale-grant-{a}", "model_version": agent0["model_version"],
                          **({} if i % 10 == 0 else {"tool_ref": "load-board", "tool_version": "1.4.0", "action": "load.read"})})
        with tenant_conn(appdb, tid) as c:
            got = service.import_events(c, tid, uid, batch)
            assert got["accepted"] == n, {k: v for k, v in got.items() if k != "items"}
        sent += n
    events_s = time.perf_counter() - t

    client = TestClient(app)

    def login(role: str) -> dict:
        tok = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"{role}@{slug}.example"}).json()["token"]
        return {"Authorization": f"Bearer {tok}"}
    h, ha = login("analyst"), login("auditor")
    cases = demo.proposals()
    allowed = next(b for c_, b, _ in cases if c_ == "authorized load read")
    denied = next(b for _, b, e in cases if e == "DENY" and b.get("destination_ref"))

    def decide(body: dict):
        def go():
            a = rnd.randrange(agents)
            b = {**body, "agent_ref": f"scale-agent-{a}", "delegation_ref": f"scale-grant-{a}", "request_id": f"sp-{uuid.uuid4().hex[:12]}",
                 "run_id": f"sp-run-{uuid.uuid4().hex[:10]}"}
            r = client.post("/api/v1/ai/decisions", headers=h, json=b)
            assert r.status_code in (200, 201), r.text[:300]
        return go

    def get(path: str, headers: dict = h):
        def go():
            r = client.get("/api/v1" + path, headers=headers)
            assert r.status_code == 200, (path, r.status_code, r.text[:200])
        return go

    def export():
        r = client.post("/api/v1/ai/exports", headers=ha, json={"days": 1})
        assert r.status_code == 201, r.text[:300]
        export.last = r.json()
    for fn in (decide(allowed), decide(denied)):
        for _ in range(20):
            fn()
    result = {"agents": agents, "events": events, "tenant": slug,
              "load": {"inventory_s": round(inventory_s, 1), "events_s": round(events_s, 1), "events_per_s": round(events / events_s)},
              "decision_allowed": timed(decide(allowed), samples), "decision_denied_with_alert": timed(decide(denied), samples),
              "reads": {p: timed(get(p), 30) for p in ("/ai/overview", "/ai/assets?limit=50", "/ai/runs?limit=50", "/ai/coverage/domains",
                                                       "/ai/containment",
                                                       "/ai/decisions?outcome=DENY&limit=100", "/ai/autonomy?agent_ref=scale-agent-0")},
              "export_1_day": timed(export, 3)}
    scope = export.last.get("scope") or {}
    result["export_complete"] = scope.get("complete")
    result["export_files_cut_at_row_cap"] = sorted(k for k, f in (scope.get("files") or {}).items() if not f["complete"])
    with tenant_conn(appdb, tid) as c:
        tables = ("ai_agents", "ai_delegations", "ai_events", "ai_runs", "ai_decisions", "alerts")
        result["rows"] = {t_: scalar(c, f"SELECT count(*) FROM {t_}") for t_ in tables}   # noqa: S608
    return result


def reads_only(slug: str) -> dict:
    """Time the reads again for a tenant an earlier run of this script left in the scratch database."""
    from fastapi.testclient import TestClient

    from apps.api.main import app
    client = TestClient(app)
    tok = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"analyst@{slug}.example"}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}

    def get(path: str):
        def go():
            r = client.get("/api/v1" + path, headers=h)
            assert r.status_code == 200, (path, r.status_code, r.text[:200])
        return go
    return {"tenant": slug, "reads": {p: timed(get(p), 30) for p in ("/ai/overview", "/ai/coverage", "/ai/assets?limit=50", "/ai/runs?limit=50")}}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reads-only", help="slug of a tenant an earlier run left in the scratch database: time its reads and stop")
    ap.add_argument("--tiers", default="100:10000,1000:100000")
    ap.add_argument("--samples", type=int, default=300)
    ap.add_argument("--out")
    args = ap.parse_args()
    if args.reads_only:
        print(json.dumps(reads_only(args.reads_only)))
        return
    run = uuid.uuid4().hex[:8]
    out = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"), "mode": "SHADOW", "clients": 1,
           "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()}, "tiers": []}
    for spec in args.tiers.split(","):
        a, e = (int(x) for x in spec.split(":"))
        r = tier(a, e, args.samples, run)
        out["tiers"].append(r)
        print(json.dumps(r))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
