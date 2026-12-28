"""Append-only, hash-chained audit log.

The application role has INSERT and SELECT only on ``audit_log``. The hash chain makes
some tampering detectable; it does not make storage immutable (see docs/threat-model.md).
"""
import uuid
from datetime import UTC
from typing import Any

from sqlalchemy import Connection, event
from sqlalchemy.engine import Engine
from sqlalchemy.pool import Pool

from packages.core.db import execute_many, jdump, one, rows, scalar
from packages.core.hashing import sha256_bytes, sha256_json

GENESIS = "0" * 64


def _entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    return sha256_bytes((prev_hash + jdump(body)).encode())


_INSERT = """INSERT INTO audit_log (tenant_id, actor_id, action, object_type, object_id, decision, reason,
             policy_version, before_hash, after_hash, evidence_refs, correlation_id, at, prev_hash, entry_hash)
           VALUES (:tenant_id, :actor_id, :action, :object_type, :object_id, :decision, :reason,
             :policy_version, :before_hash, :after_hash, CAST(:evidence_refs AS jsonb), :correlation_id,
             :at_ts, :prev_hash, :entry_hash)"""


_INSERT_WITH_ID = _INSERT.replace("(tenant_id,", "(id, tenant_id,", 1).replace("VALUES (:tenant_id,", "VALUES (:id, :tenant_id,", 1)

# ---- entries held until the end of a request (owner decision of 2026-12-29) -------------------------------------
# The chain needs one writer at a time per tenant, and the lock that orders the writers is held until the commit.
# Taken at a request's first entry, it also covered everything the request did afterwards, so a tenant's requests
# queued for each other's remaining work. On a connection opened with ``tenant_conn(..., defer_audit=True)`` the
# entries are instead held on the connection, in order, and appended in one step just before the commit: the lock
# then covers that step and the commit, and nothing else. What does not change: the body, the hash, the order of a
# request's own entries, one linear chain per tenant, and that an entry exists only if its request committed.
#
# What keeps an entry from being lost or written wrongly:
# * the commit is refused while entries are still held (``_refuse_commit``): an action cannot commit unaudited;
# * a savepoint that is rolled back drops the entries queued inside it, and a rollback drops all of them;
# * whatever reads the log in a request calls ``flush`` first, so it reads the request's own entries too.
_PENDING = "acip_audit_pending"
_MARKS = "acip_audit_savepoints"


def defer(conn: Connection) -> None:
    """Hold this connection's entries until ``flush``. Only ``tenant_conn`` calls this, and it flushes before the commit."""
    conn.info[_PENDING] = []
    conn.info[_MARKS] = []


def end_deferral(conn: Connection) -> None:
    """Forget the held entries. Called when the transaction is over, so the pooled connection starts clean."""
    conn.info.pop(_PENDING, None)
    conn.info.pop(_MARKS, None)


def flush(conn: Connection) -> int:
    """Append the held entries now, in the order they were made. After this the tenant's lock is held until the commit."""
    held = conn.info.get(_PENDING)
    if not held:
        return 0
    entries = list(held)
    held.clear()
    tenants = list(dict.fromkeys(e["tenant_id"] for e in entries))
    for tenant_id in tenants:      # one tenant per connection in practice
        _append(conn, tenant_id, [e for e in entries if e["tenant_id"] == tenant_id])
    return len(entries)


def _append(conn: Connection, tenant_id: str, entries: list[dict[str, Any]]) -> None:
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"audit:{tenant_id}")
    prev = scalar(conn, "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1") or GENESIS
    at = scalar(conn, "SELECT clock_timestamp()")
    params = []
    for e in entries:
        body = _body(tenant_id, at, **e["fields"])
        entry_hash = _entry_hash(prev, body)
        params.append({**body, "id": e["id"], "evidence_refs": jdump(body["evidence_refs"]), "at_ts": at, "prev_hash": prev,
                       "entry_hash": entry_hash})
        prev = entry_hash
    execute_many(conn, _INSERT_WITH_ID, params)


def _hold(conn: Connection, tenant_id: str, fields: dict[str, Any]) -> str:
    entry_id = str(uuid.uuid4())
    conn.info[_PENDING].append({"tenant_id": str(tenant_id), "id": entry_id, "fields": fields})
    return entry_id


# Savepoints nest, and the driver names one only after this event, so the marks are a stack: the savepoint that ends
# (released or rolled back) is the one opened last.
@event.listens_for(Engine, "savepoint")
def _mark(conn: Connection, name: str | None) -> None:
    if _PENDING in conn.info:
        conn.info[_MARKS].append(len(conn.info[_PENDING]))


@event.listens_for(Engine, "rollback_savepoint")
def _drop_since(conn: Connection, name: str, context: Any) -> None:
    if _PENDING in conn.info and conn.info[_MARKS]:
        del conn.info[_PENDING][conn.info[_MARKS].pop():]


@event.listens_for(Engine, "release_savepoint")
def _unmark(conn: Connection, name: str, context: Any) -> None:
    if conn.info.get(_MARKS):
        conn.info[_MARKS].pop()


# Holding ends with the transaction, whoever started it and however it ends: a pooled connection never carries it to
# its next user.
@event.listens_for(Engine, "rollback")
def _drop_all(conn: Connection) -> None:
    end_deferral(conn)


@event.listens_for(Engine, "commit")
def _refuse_commit(conn: Connection) -> None:
    held = conn.info.get(_PENDING)
    end_deferral(conn)
    if held:
        raise RuntimeError(f"{len(held)} audit entries were not written before the commit; the transaction is refused")


@event.listens_for(Pool, "checkin")
def _clean_on_return(dbapi_conn: Any, record: Any) -> None:
    record.info.pop(_PENDING, None)
    record.info.pop(_MARKS, None)


def _body(tenant_id: str, at: Any, *, actor_id: str | None = None, action: str, object_type: str, object_id: str | None = None,
          decision: str = "allow", reason: str = "", policy_version: str | None = None, before: Any = None, after: Any = None,
          evidence_refs: list[str] | None = None, correlation_id: str | None = None) -> dict[str, Any]:
    return {
        "tenant_id": str(tenant_id),
        "actor_id": str(actor_id) if actor_id else None,
        "action": action,
        "object_type": object_type,
        "object_id": str(object_id) if object_id else None,
        "decision": decision,
        "reason": reason,
        "policy_version": policy_version,
        "before_hash": sha256_json(before) if before is not None else None,
        "after_hash": sha256_json(after) if after is not None else None,
        "evidence_refs": [str(e) for e in (evidence_refs or [])],
        "correlation_id": correlation_id,
        "at": at.astimezone(UTC).isoformat(),      # always in UTC: the hash must not depend on a session's time zone
    }


def audit(
    conn: Connection,
    *,
    tenant_id: str,
    actor_id: str | None,
    action: str,
    object_type: str,
    object_id: str | None = None,
    decision: str = "allow",
    reason: str = "",
    policy_version: str | None = None,
    before: Any = None,
    after: Any = None,
    evidence_refs: list[str] | None = None,
    correlation_id: str | None = None,
) -> str:
    if _PENDING in conn.info:      # a request connection: held, and appended with the request's other entries before the commit
        return _hold(conn, tenant_id, {"actor_id": actor_id, "action": action, "object_type": object_type, "object_id": object_id,
                                       "decision": decision, "reason": reason, "policy_version": policy_version, "before": before,
                                       "after": after, "evidence_refs": evidence_refs, "correlation_id": correlation_id})
    # Serialize appends per tenant so the chain has a single linear order.
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"audit:{tenant_id}")
    prev = scalar(conn, "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1") or GENESIS
    at = scalar(conn, "SELECT clock_timestamp()")
    body = _body(tenant_id, at, actor_id=actor_id, action=action, object_type=object_type, object_id=object_id, decision=decision,
                 reason=reason, policy_version=policy_version, before=before, after=after, evidence_refs=evidence_refs,
                 correlation_id=correlation_id)
    entry_hash = _entry_hash(prev, body)
    row = one(conn, _INSERT + " RETURNING id",
              **{**body, "evidence_refs": jdump(body["evidence_refs"]), "at_ts": at}, prev_hash=prev, entry_hash=entry_hash)
    return str(row["id"])


def audit_many(conn: Connection, tenant_id: str, entries: list[dict[str, Any]]) -> int:
    """Append one entry per item, in the order given, each chained to the one before it (owner decision D-11).

    The same lock, body and hash as ``audit``; what differs is that the lock is taken and the chain's end read
    once, and the rows are sent in one round trip. Every entry carries the time the batch was written. Each item
    holds the keyword arguments of ``audit`` except ``conn`` and ``tenant_id``."""
    if not entries:
        return 0
    if _PENDING in conn.info:      # held in the same order, behind what the request already holds
        for e in entries:
            _hold(conn, tenant_id, e)
        return len(entries)
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"audit:{tenant_id}")
    prev = scalar(conn, "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1") or GENESIS
    at = scalar(conn, "SELECT clock_timestamp()")
    params = []
    for e in entries:
        body = _body(tenant_id, at, **e)
        entry_hash = _entry_hash(prev, body)
        params.append({**body, "evidence_refs": jdump(body["evidence_refs"]), "at_ts": at, "prev_hash": prev, "entry_hash": entry_hash})
        prev = entry_hash
    # One statement per entry, sent in order in one round trip, so the sequence numbers follow the chain.
    execute_many(conn, _INSERT, params)
    return len(params)


VERIFY_BATCH = 5_000


def verify_chain(conn: Connection, after_seq: int | None = None, limit: int | None = None) -> dict[str, Any]:
    """Recompute the chain for the current tenant. Returns the first broken sequence, if any.

    Entries are read in batches, so memory does not grow with the log. With ``limit`` at most that many
    entries are checked; if more remain the result is ``ok: None`` and ``complete: False`` with
    ``next_after_seq`` to continue from. A partial check is not a pass. ``after_seq`` continues after an
    entry an earlier call reached: the first entry checked must chain to that entry's stored hash, so the
    calls together check every link. An unknown ``after_seq`` raises LookupError.
    """
    flush(conn)
    prev = GENESIS
    if after_seq is not None:
        prev = scalar(conn, "SELECT entry_hash FROM audit_log WHERE seq = :s", s=after_seq)
        if prev is None:
            raise LookupError("no audit entry with that sequence")
    count, last = 0, after_seq
    while True:
        take = VERIFY_BATCH if limit is None else min(VERIFY_BATCH, limit - count + 1)   # one more, to know whether any remain
        batch = rows(conn, "SELECT * FROM audit_log WHERE seq > :s ORDER BY seq LIMIT :n", s=last if last is not None else -1, n=take)
        for r in batch:
            if limit is not None and count >= limit:
                return {"ok": None, "entries": count, "broken_at_seq": None, "complete": False, "through_seq": last, "next_after_seq": last}
            body = {
                "tenant_id": str(r["tenant_id"]),
                "actor_id": str(r["actor_id"]) if r["actor_id"] else None,
                "action": r["action"],
                "object_type": r["object_type"],
                "object_id": r["object_id"],
                "decision": r["decision"],
                "reason": r["reason"],
                "policy_version": r["policy_version"],
                "before_hash": r["before_hash"],
                "after_hash": r["after_hash"],
                "evidence_refs": r["evidence_refs"],
                "correlation_id": r["correlation_id"],
                "at": r["at"].astimezone(UTC).isoformat(),
            }
            if r["prev_hash"] != prev or r["entry_hash"] != _entry_hash(prev, body):
                return {"ok": False, "entries": count, "broken_at_seq": r["seq"], "complete": False, "through_seq": last, "next_after_seq": None}
            prev, last = r["entry_hash"], r["seq"]
            count += 1
        if len(batch) < take:
            return {"ok": True, "entries": count, "broken_at_seq": None, "complete": True, "through_seq": last, "next_after_seq": None}
