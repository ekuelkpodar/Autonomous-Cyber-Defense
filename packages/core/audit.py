"""Append-only, hash-chained audit log.

The application role has INSERT and SELECT only on ``audit_log``. The hash chain makes
some tampering detectable; it does not make storage immutable (see docs/threat-model.md).
"""
from typing import Any

from sqlalchemy import Connection

from packages.core.db import jdump, one, rows, scalar
from packages.core.hashing import sha256_bytes, sha256_json

GENESIS = "0" * 64


def _entry_hash(prev_hash: str, body: dict[str, Any]) -> str:
    return sha256_bytes((prev_hash + jdump(body)).encode())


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
    body = {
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
        "at": at.isoformat(),
    }
    entry_hash = _entry_hash(prev, body)
    row = one(
        conn,
        """INSERT INTO audit_log (tenant_id, actor_id, action, object_type, object_id, decision, reason,
             policy_version, before_hash, after_hash, evidence_refs, correlation_id, at, prev_hash, entry_hash)
           VALUES (:tenant_id, :actor_id, :action, :object_type, :object_id, :decision, :reason,
             :policy_version, :before_hash, :after_hash, CAST(:evidence_refs AS jsonb), :correlation_id,
             :at_ts, :prev_hash, :entry_hash) RETURNING id""",
        **{**body, "evidence_refs": jdump(body["evidence_refs"]), "at_ts": at},
        prev_hash=prev,
        entry_hash=entry_hash,
    )
    return str(row["id"])


def verify_chain(conn: Connection) -> dict[str, Any]:
    """Recompute the chain for the current tenant. Returns the first broken sequence, if any."""
    prev = GENESIS
    count = 0
    for r in rows(conn, "SELECT * FROM audit_log ORDER BY seq"):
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
            "at": r["at"].isoformat(),
        }
        if r["prev_hash"] != prev or r["entry_hash"] != _entry_hash(prev, body):
            return {"ok": False, "entries": count, "broken_at_seq": r["seq"]}
        prev = r["entry_hash"]
        count += 1
    return {"ok": True, "entries": count, "broken_at_seq": None}
