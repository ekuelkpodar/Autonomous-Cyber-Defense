"""Backup records and restore-test evidence per business service (capability 078). Derived on each read.

A backup record is one person's statement that a backup of a service was taken at a time, with an optional digest, size,
whether it is encrypted and where it is kept. The platform holds no backup, connects to no backup system and checks no
digest: a digest is ``declared``, never verified.

For each service the view puts three stated things side by side: the newest backup record against the service's recovery
point objective, the newest restore-test exercise (``packages/risk/continuity.py``), and, when that exercise names an
evidence record, the last check of the copy held here (``packages/core/custody.py``). Nothing is scored.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import one, rows

BACKUPS_VERSION = "backup-records-1.0"
SERVICE_CAP = 2_000

CAUTION = ("A backup record is a person's statement; no backup is held or opened here and a digest is declared, not verified. A restore "
           "test is one person's exercise record. 'copy matches' concerns the evidence file held here, not the backup itself.")

_SERVICES = "SELECT id::text AS id, external_id, name, rpo_minutes FROM business_services ORDER BY name, id LIMIT :n"
_LATEST = """SELECT DISTINCT ON (service_id) service_id::text AS service_id, id::text AS id, taken_at, label, declared_sha256, size_bytes,
                    encrypted, location_kind, recorded_by::text AS recorded_by, created_at
             FROM backup_records WHERE service_id = ANY(CAST(:s AS uuid[])) ORDER BY service_id, taken_at DESC, created_at DESC"""
_RESTORE = """SELECT DISTINCT ON (service_id) service_id::text AS service_id, id::text AS id, held_on, evidence_id::text AS evidence_id,
                     recorded_by::text AS recorded_by
              FROM continuity_exercises WHERE service_id = ANY(CAST(:s AS uuid[])) AND kind = 'restore_test'
              ORDER BY service_id, held_on DESC, created_at DESC"""
_CHECKS = """SELECT DISTINCT ON (evidence_id) evidence_id::text AS evidence_id, action, created_at FROM evidence_custody
             WHERE evidence_id = ANY(CAST(:e AS uuid[])) AND action IN ('copy_matches', 'copy_differs', 'copy_missing', 'copy_not_held')
             ORDER BY evidence_id, created_at DESC, id DESC"""


class BackupError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def services(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"backups_version": BACKUPS_VERSION, "caution": CAUTION, "read_limits": {"services": SERVICE_CAP}}
    found = rows(conn, _SERVICES, n=SERVICE_CAP + 1)
    if len(found) > SERVICE_CAP:
        return {**base, "complete": None, "services": [],
                "reason": f"More than {SERVICE_CAP} services; nothing is judged on a part of them."}
    ids = [s["id"] for s in found]
    latest = {b["service_id"]: b for b in rows(conn, _LATEST, s=ids)} if ids else {}
    restore = {x["service_id"]: x for x in rows(conn, _RESTORE, s=ids)} if ids else {}
    evidence = [x["evidence_id"] for x in restore.values() if x["evidence_id"]]
    checks = {c["evidence_id"]: c for c in rows(conn, _CHECKS, e=evidence)} if evidence else {}
    out = []
    for s in found:
        b, x = latest.get(s["id"]), restore.get(s["id"])
        age = None if b is None else max(0, int((now - b["taken_at"]).total_seconds() // 60))
        against = ("no_backup_recorded" if b is None else "no_objective_stated" if s["rpo_minutes"] is None
                   else "within_objective" if age is not None and age <= s["rpo_minutes"] else "older_than_objective")
        if x is None:
            test: dict[str, Any] = {"state": "none_recorded"}
        else:
            c = checks.get(x["evidence_id"]) if x["evidence_id"] else None
            test = {"state": "recorded", "exercise_id": x["id"], "held_on": x["held_on"], "recorded_by": x["recorded_by"],
                    "held_after_latest_backup": None if b is None else x["held_on"] >= b["taken_at"].astimezone(UTC).date(),
                    "evidence": {"state": "none_attached"} if not x["evidence_id"] else
                    {"state": "never_checked", "evidence_id": x["evidence_id"]} if c is None else
                    {"state": c["action"], "evidence_id": x["evidence_id"], "checked_at": c["created_at"]}}
        out.append({"service": {"id": s["id"], "external_id": s["external_id"], "name": s["name"]}, "rpo_minutes": s["rpo_minutes"],
                    "latest_backup": None if b is None else {
                        "id": b["id"], "taken_at": b["taken_at"], "label": b["label"], "age_minutes": age, "size_bytes": b["size_bytes"],
                        "digest": "none_stated" if not b["declared_sha256"] else "declared", "declared_sha256": b["declared_sha256"],
                        "encrypted": "not_stated" if b["encrypted"] is None else "stated_yes" if b["encrypted"] else "stated_no",
                        "location_kind": b["location_kind"], "recorded_by": b["recorded_by"]},
                    "backup_against_recovery_point_objective": against, "restore_test": test})
    return {**base, "complete": True, "as_of": now, "services": out,
            "totals": {"services": len(out), "with_a_backup_record": sum(1 for o in out if o["latest_backup"]),
                       "with_a_restore_test": sum(1 for o in out if o["restore_test"]["state"] == "recorded"),
                       "restore_test_evidence_copy_matches": sum(
                           1 for o in out if o["restore_test"].get("evidence", {}).get("state") == "copy_matches")}}


def record(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    if body.taken_at > now:
        raise BackupError("invalid_request", "A backup is recorded after it was taken: taken_at is in the future.", 422)
    # A foreign key is checked without row-level security: the service is looked up on the tenant's connection.
    svc = one(conn, "SELECT id FROM business_services WHERE id = CAST(:s AS uuid)", s=body.service_id)
    if svc is None:
        raise BackupError("not_found", "Service not found.", 404)
    row = one(conn, """INSERT INTO backup_records (tenant_id, service_id, taken_at, label, declared_sha256, size_bytes, encrypted,
                                                   location_kind, recorded_by)
                       VALUES (:t, :s, :at, :l, :h, :sz, :e, :k, :a)
                       RETURNING id::text AS id, service_id::text AS service_id, taken_at, label, declared_sha256, size_bytes, encrypted,
                                 location_kind, recorded_by::text AS recorded_by, created_at""",
              t=tenant_id, s=str(svc["id"]), at=body.taken_at, l=body.label, h=body.declared_sha256, sz=body.size_bytes, e=body.encrypted,
              k=body.location_kind, a=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="backup.recorded", object_type="backup_record", object_id=row["id"],
          correlation_id=request_id)
    return {**row, "digest": "declared" if row["declared_sha256"] else "none_stated"}
