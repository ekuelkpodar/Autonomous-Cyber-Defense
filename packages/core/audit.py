"""Append-only, hash-chained audit log.

The application role has INSERT and SELECT only on ``audit_log``. The hash chain makes
some tampering detectable; it does not make storage immutable (see docs/threat-model.md).
"""
from datetime import UTC
from typing import Any

from sqlalchemy import Connection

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
