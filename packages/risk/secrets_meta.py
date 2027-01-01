"""Metadata about secrets and their rotation status (capability 049). Never a secret's value.

A record says that a secret exists: its name, kind, owner, where it is kept, which inventory identity uses it, how often
the tenant says it should be rotated and when it was last rotated. All of it is the tenant's statement. The platform
connects to no secrets store, reads no secret and has no column, field or log line for a value; a name that looks like a
pasted secret is refused (a guard against a mistake, not a guarantee).

The rotation status is derived on each read from the stated dates and is never stored. It says whether the stated last
rotation lies within the stated period; it does not show that a rotation happened or that the old value stopped working.
"""
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import one, rows

SECRETS_VERSION = "secret-metadata-1.0"
ROW_CAP = 5_000
DEFAULT_SOON_DAYS, MAX_SOON_DAYS = 30, 365
# A long unbroken run of key-like characters, or a key block header, in a field that should hold a name.
_LOOKS_LIKE_A_VALUE = re.compile(r"[A-Za-z0-9+=]{32,}|-----BEGIN|eyJ[A-Za-z0-9_-]{10,}\.")

CAUTION = ("Metadata only, as the tenant states it: no secret value is held, read or checked, and no secrets store is connected. "
           "'within period' means the stated last rotation lies within the stated period; it does not show a rotation happened.")

_LIST = """SELECT s.id::text AS id, s.external_id, s.kind, s.owner, s.store_label, s.rotation_days, s.last_rotated_at, s.expires_at,
                  s.status, s.version, s.updated_at, i.external_id AS identity
           FROM secret_records s LEFT JOIN identities i ON i.id = s.identity_id ORDER BY s.external_id LIMIT :n"""


class SecretError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def looks_like_a_value(text: str | None) -> bool:
    return bool(text) and _LOOKS_LIKE_A_VALUE.search(text or "") is not None


def rotation(r: dict[str, Any], now: datetime) -> dict[str, Any]:
    if r["status"] == "retired":
        return {"state": "retired"}
    if r["rotation_days"] is None:
        return {"state": "no_period_stated"}
    if r["last_rotated_at"] is None:
        return {"state": "no_rotation_stated", "period_days": r["rotation_days"]}
    due = r["last_rotated_at"] + timedelta(days=r["rotation_days"])
    return {"state": "within_period" if now <= due else "overdue", "period_days": r["rotation_days"], "due_at": due,
            "days_overdue": max(0, (now - due).days) if now > due else 0}


def expiry(r: dict[str, Any], now: datetime, soon_days: int) -> dict[str, Any]:
    if r["status"] == "retired":
        return {"state": "retired"}
    if r["expires_at"] is None:
        return {"state": "no_expiry_stated"}
    if r["expires_at"] <= now:
        return {"state": "expired", "expires_at": r["expires_at"]}
    return {"state": "expires_soon" if r["expires_at"] <= now + timedelta(days=soon_days) else "later", "expires_at": r["expires_at"]}


def inventory(conn: Connection, soon_days: int = DEFAULT_SOON_DAYS, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"secrets_version": SECRETS_VERSION, "caution": CAUTION, "soon_days": soon_days, "read_limits": {"records": ROW_CAP}}
    found = rows(conn, _LIST, n=ROW_CAP + 1)
    if len(found) > ROW_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {ROW_CAP} records; nothing is judged on a part of them."}
    items = [{"id": r["id"], "external_id": r["external_id"], "kind": r["kind"], "owner": r["owner"], "store_label": r["store_label"],
              "identity": r["identity"], "status": r["status"], "version": r["version"], "last_rotated_at": r["last_rotated_at"],
              "rotation": rotation(r, now), "expiry": expiry(r, now, soon_days)} for r in found]
    active = [i for i in items if i["status"] == "active"]
    count = lambda part, state: sum(1 for i in active if i[part]["state"] == state)  # noqa: E731
    return {**base, "complete": True, "as_of": now, "items": items,
            "totals": {"records": len(items), "active": len(active), "no_owner_stated": sum(1 for i in active if not i["owner"]),
                       "rotation": {s: count("rotation", s) for s in ("within_period", "overdue", "no_period_stated", "no_rotation_stated")},
                       "expiry": {s: count("expiry", s) for s in ("expired", "expires_soon", "later", "no_expiry_stated")}}}


def put(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None,
        now: datetime | None = None) -> tuple[dict[str, Any], bool]:
    """Create the record named by ``external_id`` or replace its metadata. Returns (record, created)."""
    now = now or datetime.now(UTC)
    for name in ("external_id", "owner", "store_label"):
        if looks_like_a_value(getattr(body, name)):
            raise SecretError("looks_like_a_secret",
                              f"The field '{name}' looks like a secret value. Only a name belongs here; nothing was stored.", 422)
    if body.last_rotated_at and body.last_rotated_at > now:
        raise SecretError("invalid_request", "last_rotated_at is in the future.", 422)
    identity = None
    if body.identity:
        # Looked up by its inventory name on the tenant's connection; another tenant's identity is simply not found.
        identity = one(conn, "SELECT id FROM identities WHERE external_id = :e", e=body.identity)
        if identity is None:
            raise SecretError("not_found", "Identity not found in the inventory.", 404)
    had = one(conn, "SELECT id FROM secret_records WHERE external_id = :e FOR UPDATE", e=body.external_id)
    args = dict(e=body.external_id, k=body.kind, o=body.owner, s=body.store_label, i=str(identity["id"]) if identity else None,
                rd=body.rotation_days, lr=body.last_rotated_at, ex=body.expires_at, st=body.status, a=actor_id)
    if had:
        row = one(conn, """UPDATE secret_records SET kind = :k, owner = :o, store_label = :s, identity_id = CAST(:i AS uuid), rotation_days = :rd,
                             last_rotated_at = :lr, expires_at = :ex, status = :st, recorded_by = :a, updated_at = now(), version = version + 1
                           WHERE external_id = :e RETURNING id::text AS id, external_id, version""", **args) or {}
    else:
        row = one(conn, """INSERT INTO secret_records (tenant_id, external_id, kind, owner, store_label, identity_id, rotation_days,
                                                       last_rotated_at, expires_at, status, recorded_by)
                           VALUES (:t, :e, :k, :o, :s, CAST(:i AS uuid), :rd, :lr, :ex, :st, :a)
                           RETURNING id::text AS id, external_id, version""", t=tenant_id, **args) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="secret_record.updated" if had else "secret_record.created",
          object_type="secret_record", object_id=row["id"], correlation_id=request_id)
    return row, not had
