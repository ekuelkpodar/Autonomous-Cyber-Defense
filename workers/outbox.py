"""Outbox worker: leased, idempotent, at-least-once processing with dead-lettering.

Messages are claimed across tenants through a narrow SECURITY DEFINER function; every handler
then runs inside that message's tenant RLS scope. Handler work and the acknowledgement commit
together, so a crash before commit simply lets the lease expire and the message be replayed.
"""
import logging
import os
import socket
import threading
import time
from collections.abc import Callable
from typing import Any

from sqlalchemy import Connection, Engine
from sqlalchemy.exc import IntegrityError

from packages.connectors.ingest import match_findings
from packages.core import telemetry
from packages.core.db import execute, rows, scalar, tenant_conn
from packages.core.outbox import enqueue
from packages.detection.engine import detect_events, detect_findings
from packages.graph.projection import project_tenant
from packages.risk.service import recompute

log = logging.getLogger("acip.worker")
MAX_ATTEMPTS = 5
LEASE_SECONDS = 60

def rematch(conn: Connection, tenant_id: str) -> None:
    """Reference data changed outside a request (offline import): re-match, then refresh what depends on it."""
    match_findings(conn, tenant_id)
    for topic in ("detect.findings", "risk.recompute", "graph.project"):
        enqueue(conn, tenant_id, topic, dedup_key=topic)


Handler = Callable[[Connection, str, dict[str, Any]], Any]
HANDLERS: dict[str, Handler] = {
    "detect.events": lambda c, t, p: detect_events(c, t, p["import_job_id"]),
    "detect.findings": lambda c, t, p: detect_findings(c, t),
    "risk.recompute": lambda c, t, p: recompute(c, t, p.get("asset_ids")),
    "graph.project": lambda c, t, p: project_tenant(c, t, asset_ids=p.get("asset_ids")),
    "findings.match": lambda c, t, p: rematch(c, t),
}


_FAIL_SQL = """UPDATE outbox SET status = :st, last_error = :err, lease_owner = NULL, lease_until = NULL,
                 updated_at = now(), processed_at = CASE WHEN :st = 'done' THEN now() ELSE processed_at END,
                 available_at = now() + make_interval(secs => :backoff) WHERE id = :i"""


def _record_failure(engine: Engine, tenant_id: str, msg: dict[str, Any], error: Exception) -> None:
    """Back to pending with backoff, or dead after the last attempt. If the same work was queued
    again while this message was being processed, that newer message will do it: this one is
    closed as superseded instead of colliding with it (one pending message per dedup key)."""
    err = f"{type(error).__name__}: {error}"[:450]
    params = {"err": err, "backoff": min(2 ** msg["attempts"], 300), "i": msg["id"]}
    if msg["attempts"] >= MAX_ATTEMPTS:
        with tenant_conn(engine, tenant_id) as conn:
            execute(conn, _FAIL_SQL, st="dead", **params)
        return
    try:
        with tenant_conn(engine, tenant_id) as conn:
            execute(conn, _FAIL_SQL, st="pending", **params)
    except IntegrityError:
        with tenant_conn(engine, tenant_id) as conn:
            execute(conn, _FAIL_SQL, st="done", **{**params, "err": f"superseded by a newer queued message; {err}"[:500]})


def run_once(engine: Engine, worker_id: str | None = None, limit: int = 20,
             handlers: dict[str, Handler] | None = None) -> int:
    """Claim and process up to ``limit`` messages. Returns the number processed successfully."""
    handlers = handlers or HANDLERS
    worker_id = worker_id or f"{socket.gethostname()}:{os.getpid()}"
    with engine.begin() as conn:
        claimed = rows(conn, "SELECT * FROM claim_outbox(:w, :l, :s)", w=worker_id, l=limit, s=LEASE_SECONDS)
    done = 0
    for msg in claimed:
        tenant_id = str(msg["tenant_id"])
        topic, started = msg["topic"], time.perf_counter()
        # A topic nobody handles is reported under one label, so a bad message cannot create series.
        label = topic if topic in handlers else "unknown"
        try:
            with telemetry.span(f"outbox {label}", kind="consumer", topic=label, **{
                    "acip.tenant_id": tenant_id, "acip.outbox.message_id": str(msg["id"]),
                    "acip.outbox.attempt": msg["attempts"]}), tenant_conn(engine, tenant_id) as conn:
                handler = handlers.get(topic)
                if handler is None:
                    raise KeyError(f"no handler for topic {topic}")
                handler(conn, tenant_id, msg["payload"])
                lag = scalar(conn, "UPDATE outbox SET status = 'done', processed_at = now(), lease_owner = NULL, "
                                   "lease_until = NULL, updated_at = now() WHERE id = :i "
                                   "RETURNING extract(epoch FROM now() - created_at)", i=msg["id"])
            done += 1
            telemetry.count("acip.outbox.messages", topic=label, outcome="done")
            if lag is not None:
                telemetry.record("acip.outbox.lag", float(lag), topic=label)
        except Exception as e:  # noqa: BLE001 - failure is recorded and retried with backoff
            log.warning("outbox message %s failed (attempt %s): %s", msg["id"], msg["attempts"], type(e).__name__)
            telemetry.count("acip.outbox.messages", topic=label, outcome="dead" if msg["attempts"] >= MAX_ATTEMPTS else "retry")
            _record_failure(engine, tenant_id, msg, e)
        telemetry.record("acip.outbox.handler.duration", (time.perf_counter() - started) * 1000, topic=label)
    return done


def drain(engine: Engine, max_rounds: int = 50) -> int:
    """Process until no immediately-available message remains (used by tests, seed and demo)."""
    total = 0
    for _ in range(max_rounds):
        n = run_once(engine)
        total += n
        if n == 0:
            break
    return total


def run_forever(engine: Engine, stop: threading.Event, interval: float = 1.0) -> None:
    while not stop.is_set():
        try:
            if run_once(engine) == 0:
                stop.wait(interval)
        except Exception:  # noqa: BLE001
            log.exception("worker loop error")
            stop.wait(interval * 5)


if __name__ == "__main__":
    from apps.api.settings import get_settings
    from packages.core.db import get_engine

    logging.basicConfig(level=logging.INFO)
    s = get_settings()
    s.assert_safe()
    if telemetry.configure_from_settings(s, "acip-worker"):
        _eng = get_engine(s.database_url)

        def _backlog() -> list[dict[str, Any]]:
            with _eng.connect() as c:
                return rows(c, "SELECT * FROM outbox_stats()")
        telemetry.set_backlog_source(_backlog)
    ev = threading.Event()
    try:
        run_forever(get_engine(s.database_url), ev)
    except KeyboardInterrupt:
        ev.set()
        time.sleep(0.1)
    finally:
        telemetry.shutdown()
