"""Measure AI event intake on a scratch database: a batch imported by a signed-in person against the same batch signed
with a machine key (D-13). One machine, one client, one run: a measurement, not a guarantee.

It creates its own synthetic tenant (`aiintake-<random>`), calls the application in-process (routing, middleware, RLS
session; no network hop, no TLS) and sends batches of new `tool.requested` events for one synthetic run. The key pair is
made here for the measurement and thrown away. Every event is new, so this is the insert path, not the duplicate path.

Point ACIP_DATABASE_URL / ACIP_DATABASE_ADMIN_URL at a SCRATCH database. Usage:
    python scripts/ai_intake_perf.py [--sizes 1,100,2000] [--repeats 20] [--out var/ai_intake_perf.json]
"""
import argparse
import base64
import json
import os
import platform
import statistics
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def batch(size: int) -> bytes:
    from packages.aigov.contracts import AI_EVENT_SCHEMA
    now, tag = datetime.now(UTC), uuid.uuid4().hex[:10]
    return json.dumps({"events": [
        {"schema_version": AI_EVENT_SCHEMA, "event_id": f"perf-{tag}-{i}", "source_id": "perf-collector-synthetic", "event_type": "tool.requested",
         "occurred_at": (now - timedelta(seconds=size - i)).isoformat(), "run_id": "perf-run-1", "agent_ref": "perf-agent",
         "request_id": f"req-{tag}-{i}", "tool_ref": "perf-tool", "action": "record.read"} for i in range(size)]}).encode()


def measure(paths: dict, size: int, repeats: int) -> list[dict]:
    """The paths take turns, batch by batch, so a slow stretch of the machine or the database falls on both."""
    ms: dict[str, list[float]] = {name: [] for name in paths}
    for send in paths.values():
        send(batch(size))  # warm-up
    for _ in range(repeats):
        for name, send in paths.items():
            body = batch(size)
            t = time.perf_counter()
            out = send(body)
            ms[name].append((time.perf_counter() - t) * 1000)
            assert out["accepted"] == size, out
    rows = []
    for name, got in ms.items():
        med = statistics.median(got)
        rows.append({"path": name, "batch_size": size, "batches": repeats, "median_ms": round(med, 1), "min_ms": round(min(got), 1),
                     "max_ms": round(max(got), 1), "events_per_s_at_median": round(size / med * 1000)})
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="1,100,2000")
    ap.add_argument("--repeats", type=int, default=20)
    ap.add_argument("--out")
    args = ap.parse_args()

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from fastapi.testclient import TestClient

    from apps.api.main import app
    from apps.api.settings import get_settings
    from packages.aigov import machine
    from packages.core.db import get_engine, scalar, tenant_conn
    from packages.core.provision import ensure_tenant, ensure_user

    s = get_settings()
    admin, appdb = get_engine(s.database_admin_url), get_engine(s.database_url)
    slug = f"aiintake-{uuid.uuid4().hex[:8]}"
    tid = str(ensure_tenant(admin, slug, "AI intake measurement (synthetic)", is_demo=True))
    for role in ("analyst", "tenant_admin"):
        ensure_user(admin, tid, f"{role}@{slug}.example", role, role)
    client = TestClient(app)

    def token(role: str) -> dict:
        r = client.post("/api/v1/auth/dev-login", json={"tenant": slug, "email": f"{role}@{slug}.example"})
        return {"Authorization": "Bearer " + r.json()["token"]}

    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    cred = client.post("/api/v1/machine-credentials", headers=token("tenant_admin"),
                       json={"name": "perf (synthetic)", "public_key": pub}).json()["id"]
    analyst = {**token("analyst"), "Content-Type": "application/json"}

    def by_person(body: bytes) -> dict:
        r = client.post("/api/v1/ai/events/batches", headers=analyst, content=body)
        assert r.status_code == 201, r.text[:300]
        return r.json()

    def signed(body: bytes) -> dict:
        h = machine.sign(key, tid, cred, datetime.now(UTC).isoformat(), body)
        r = client.post("/api/v1/ai/events/signed-batches", headers={**h, "Content-Type": "application/json"}, content=body)
        assert r.status_code == 201, r.text[:300]
        return r.json()

    result: dict = {"generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "host": {"cpus": os.cpu_count(), "python": platform.python_version(), "platform": platform.platform()},
                    "layout": "one client, in-process, one tenant, every event new, the two paths taking turns", "rows": []}
    for size in [int(x) for x in args.sizes.split(",")]:
        repeats = max(3, args.repeats // (1 if size <= 100 else 4))
        for row in measure({"imported by a signed-in person": by_person, "signed with a machine key": signed}, size, repeats):
            result["rows"].append(row)
            print(f"{row['path']:32} size={row['batch_size']:5} batches={row['batches']:3} median={row['median_ms']} ms "
                  f"min={row['min_ms']} max={row['max_ms']} events/s={row['events_per_s_at_median']}")
    with tenant_conn(appdb, tid) as c:
        result["rows_stored"] = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("ai_events", "ai_event_batches", "audit_log")}  # noqa: S608
    result["not_measured"] = ["several clients at once", "a network hop or TLS", "duplicate or conflicting events",
                              "a tenant that already holds many events", "refused requests (bad signature)"]
    print(json.dumps(result["rows_stored"]))
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
