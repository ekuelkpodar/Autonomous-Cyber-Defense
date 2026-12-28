"""A tenant's setting for AI event intake: whether unsigned batches are refused (owner decision of 2026-12-29).

Off by default. When on, ``POST /ai/events/batches`` is refused for the tenant and events enter only as batches
signed with a registered collector key. What the setting does not do:

* It does not make a signed batch true: a signature shows that the batch was signed with the registered key.
* It does not touch events already stored, and it judges nothing again.
* It does not apply to the platform's own seeding of synthetic demo data, which does not pass the API.
"""
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import one, scalar

NOTE = ("When on, a batch sent by a signed-in person is refused and events enter only as batches signed with a registered "
        "collector key. A signature shows which registered key signed a batch, not that its events are true. Events already "
        "stored are not affected.")
NO_KEY = ("No collector key is active for this tenant. With the setting on and no active key, no AI event can be imported "
          "until a key is registered.")


class SettingsConflict(Exception):
    pass


def get_settings(conn: Connection) -> dict[str, Any]:
    row = one(conn, "SELECT require_signed_batches, updated_at, updated_by, version FROM ai_intake_settings") or {}
    keys = scalar(conn, "SELECT count(*) FROM machine_credentials WHERE kind = 'collector' AND revoked_at IS NULL") or 0
    on = bool(row.get("require_signed_batches", False))
    return {"require_signed_batches": on, "active_collector_keys": keys, "updated_at": row.get("updated_at"),
            "updated_by": row.get("updated_by"), "version": row.get("version", 0), "note": NOTE,
            "warning": NO_KEY if on and keys == 0 else None}


def unsigned_refused(conn: Connection) -> bool:
    return bool(scalar(conn, "SELECT require_signed_batches FROM ai_intake_settings"))


def put_settings(conn: Connection, tenant_id: str, actor_id: str, require_signed: bool, expected_version: int) -> dict[str, Any]:
    before = get_settings(conn)
    if before["version"] != expected_version:
        raise SettingsConflict
    done = one(conn, """INSERT INTO ai_intake_settings (tenant_id, require_signed_batches, updated_by) VALUES (:t, :r, :u)
                        ON CONFLICT (tenant_id) DO UPDATE SET require_signed_batches = EXCLUDED.require_signed_batches,
                          updated_by = EXCLUDED.updated_by, updated_at = now(), version = ai_intake_settings.version + 1
                        WHERE ai_intake_settings.version = :v RETURNING version""",
               t=tenant_id, r=require_signed, u=actor_id, v=expected_version)
    if done is None:
        raise SettingsConflict
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.intake_settings", object_type="ai_intake_settings", object_id=None,
          reason="unsigned AI event batches are " + ("refused" if require_signed else "accepted") + " from now on",
          before={"require_signed_batches": before["require_signed_batches"]}, after={"require_signed_batches": require_signed})
    return get_settings(conn)
