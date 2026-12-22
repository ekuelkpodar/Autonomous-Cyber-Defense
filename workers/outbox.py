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
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from packages.connectors.ingest import match_findings
from packages.core import telemetry
from packages.core.anchors import anchor_all
from packages.core.db import execute, rows, scalar, tenant_conn
from packages.core.outbox import enqueue
from packages.core.retention import SCHEDULE_INTERVAL_SECONDS, remove_files, run_retention
from packages.detection.engine import detect_events, detect_findings
from packages.graph.projection import project_tenant
from packages.risk.service import recompute
from packages.semantic import jobs as semantic_jobs

log = logging.getLogger("acip.worker")
MAX_ATTEMPTS = 5
LEASE_SECONDS = 60
# A handler that is meant to run long gets a lease to match when its turn comes, so a second worker does not start
# the same message while the first is still on it. Everything else keeps the short lease.
LONG_LEASE_SECONDS = {"semantic.validate": 600, "graph.project": 1800, "retention.run": 600, "findings.match": 600}

def rematch(conn: Connection, tenant_id: str) -> None:
    """Reference data changed outside a request (offline import): re-match, then refresh what depends on it."""
    match_findings(conn, tenant_id)
    for topic in ("detect.findings", "risk.recompute", "graph.project"):
        enqueue(conn, tenant_id, topic, dedup_key=topic)


def project(conn: Connection, tenant_id: str, payload: dict[str, Any]) -> None:
    """Project the graph. A whole-tenant run first closes every projection message of the tenant that is
    still waiting: each was queued by a transaction that had committed before this run read anything, so
    what it asked for is in what this run reads. If the run fails, they go back to waiting with it."""
    asset_ids = payload.get("asset_ids")
    if not asset_ids:
        covered = execute(conn, """UPDATE outbox SET status = 'done', processed_at = now(), updated_at = now(),
                                     last_error = 'covered by a whole-tenant projection'
                                   WHERE topic = 'graph.project' AND status = 'pending'""")
        telemetry.count("acip.outbox.messages", covered, topic="graph.project", outcome="covered")
    project_tenant(conn, tenant_id, asset_ids=asset_ids)


def scheduled_retention(conn: Connection, tenant_id: str) -> Callable[[], Any]:
    """Apply the tenant's retention periods (nothing under legal hold). The export files of deleted
    rows are removed by the returned step, which the worker calls only after the deletion has committed."""
    from apps.api.settings import get_settings
    report = run_retention(conn, tenant_id, apply=True)
    return lambda: remove_files(report, get_settings().artifacts_dir, tenant_id)


def schedule_retention(engine: Engine, interval_seconds: int = SCHEDULE_INTERVAL_SECONDS) -> int:
    """Queue one retention run for every tenant that has a period set, is not under legal hold and
    was not scheduled within the interval. The claim is one statement, so two workers do not both
    queue the same tenant. Returns the number of tenants queued."""
    with engine.begin() as conn:
        due = [str(r["tenant_id"]) for r in rows(conn, "SELECT claim_retention_due(:s) AS tenant_id", s=interval_seconds)]
    for tenant_id in due:
        with tenant_conn(engine, tenant_id) as conn:
            enqueue(conn, tenant_id, "retention.run", dedup_key="retention.run")
    return len(due)


Handler = Callable[[Connection, str, dict[str, Any]], Any]
HANDLERS: dict[str, Handler] = {
    "detect.events": lambda c, t, p: detect_events(c, t, p["import_job_id"]),
    "detect.findings": lambda c, t, p: detect_findings(c, t, p.get("asset_ids")),
    "risk.recompute": lambda c, t, p: recompute(c, t, p.get("asset_ids")),
    "graph.project": project,
    "findings.match": lambda c, t, p: rematch(c, t),
    "retention.run": lambda c, t, p: scheduled_retention(c, t),
    "semantic.validate": lambda c, t, p: semantic_jobs.run(c, t, p),
}


_FAIL_SQL = """UPDATE outbox SET status = :st, last_error = :err, lease_owner = NULL, lease_until = NULL,
                 updated_at = now(), processed_at = CASE WHEN :st = 'done' THEN now() ELSE processed_at END,
                 available_at = now() + make_interval(secs => :backoff)
               WHERE id = :i AND status = 'processing' AND lease_owner = :w"""
# Only the worker that holds the message may record its failure: one that lost its lease must not put a message another
# worker has finished back in the queue, or mark it dead.
_RENEW_SQL = """UPDATE outbox SET lease_until = now() + make_interval(secs => :s), updated_at = now()
                WHERE id = :i AND status = 'processing' AND lease_owner = :w RETURNING id"""


def _record_failure(engine: Engine, tenant_id: str, msg: dict[str, Any], error: Exception, worker_id: str) -> None:
    """Back to pending with backoff, or dead after the last attempt. If the same work was queued
    again while this message was being processed, that newer message will do it: this one is
    closed as superseded instead of colliding with it (one pending message per dedup key)."""
    # A database error's text carries the statement and its values: keep the class only, as logs and traces do.
    err = type(error).__name__ if isinstance(error, SQLAlchemyError) else f"{type(error).__name__}: {error}"[:450]
    params = {"err": err, "backoff": min(2 ** msg["attempts"], 300), "i": msg["id"], "w": worker_id}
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
    # The graph is derived from everything else, so its messages go last in a batch: what the other handlers
    # change and queue is then read by one projection instead of a second one.
    for msg in sorted(claimed, key=lambda m: m["topic"] == "graph.project"):
        tenant_id = str(msg["tenant_id"])
        topic, started = msg["topic"], time.perf_counter()
        # A topic nobody handles is reported under one label, so a bad message cannot create series.
        label = topic if topic in handlers else "unknown"
        try:
            # Its turn has come: take the lease again from now. If it is no longer this worker's (the batch before it ran
            # past the lease and another worker took the message), leave it to that worker.
            with tenant_conn(engine, tenant_id) as conn:
                mine = scalar(conn, _RENEW_SQL, s=LONG_LEASE_SECONDS.get(topic, LEASE_SECONDS), i=msg["id"], w=worker_id)
            if mine is None:
                telemetry.count("acip.outbox.messages", topic=label, outcome="lease_lost")
                continue
            if msg["attempts"] > MAX_ATTEMPTS:
                # Claimed more often than it may be tried: its handler never came back (the process died or was killed
                # each time). Close it instead of letting it take a place in every batch for ever.
                raise RuntimeError("claimed more often than it may be tried; the handler never returned")
            # Continues the trace of whatever queued the message, when that was recorded.
            with telemetry.span(f"outbox {label}", kind="consumer", traceparent=msg.get("trace_context"), topic=label, **{
                    "acip.tenant_id": tenant_id, "acip.outbox.message_id": str(msg["id"]),
                    "acip.outbox.attempt": msg["attempts"]}), tenant_conn(engine, tenant_id) as conn:
                handler = handlers.get(topic)
                if handler is None:
                    raise KeyError(f"no handler for topic {topic}")
                after_commit = handler(conn, tenant_id, msg["payload"])
                lag = scalar(conn, "UPDATE outbox SET status = 'done', processed_at = now(), lease_owner = NULL, "
                                   "lease_until = NULL, updated_at = now() WHERE id = :i "
                                   "RETURNING extract(epoch FROM now() - created_at)", i=msg["id"])
            done += 1
            if callable(after_commit):
                try:                      # the work is committed; a failure here must not replay it
                    after_commit()
                except Exception as e:  # noqa: BLE001
                    log.warning("outbox message %s: step after commit failed: %s", msg["id"], type(e).__name__)
            telemetry.count("acip.outbox.messages", topic=label, outcome="done")
            if lag is not None:
                telemetry.record("acip.outbox.lag", float(lag), topic=label)
        except Exception as e:  # noqa: BLE001 - failure is recorded and retried with backoff
            log.warning("outbox message %s failed (attempt %s): %s", msg["id"], msg["attempts"], type(e).__name__)
            telemetry.count("acip.outbox.messages", topic=label, outcome="dead" if msg["attempts"] >= MAX_ATTEMPTS else "retry")
            _record_failure(engine, tenant_id, msg, e, worker_id)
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


RETENTION_POLL_SECONDS = 300


def run_forever(engine: Engine, stop: threading.Event, interval: float = 1.0, retention: bool = False,
                anchors: tuple[str, str, int] | None = None) -> None:
    """Process messages until stopped. With ``retention`` the worker also queues each tenant's daily
    retention run; without it (the default) deletion happens only when the operator runs the script.
    With ``anchors`` (directory, key, interval in seconds) it also writes audit anchors on that interval."""
    next_retention = next_anchor = time.monotonic()
    while not stop.is_set():
        try:
            if anchors and time.monotonic() >= next_anchor:
                next_anchor = time.monotonic() + max(60, anchors[2])
                counts = anchor_all(engine, anchors[0], anchors[1])
                (log.warning if counts["failed"] else log.info)("audit anchors: %s", counts)
            if retention and time.monotonic() >= next_retention:
                next_retention = time.monotonic() + RETENTION_POLL_SECONDS
                schedule_retention(engine)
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
        telemetry.use_database(get_engine(s.database_url))
    ev = threading.Event()
    try:
        run_forever(get_engine(s.database_url), ev, retention=s.retention_schedule == "daily",
                    anchors=(s.audit_anchor_dir, s.audit_anchor_key, s.audit_anchor_interval_minutes * 60) if s.audit_anchor_dir else None)
    except KeyboardInterrupt:
        ev.set()
        time.sleep(0.1)
    finally:
        telemetry.shutdown()
