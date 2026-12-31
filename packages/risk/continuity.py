"""Continuity view (capability 079): each business service's stated recovery objectives next to its exercise records.

Everything here is derived on each read from what the tenant stated and recorded:

* the objectives are the inventory's ``rto_minutes`` and ``rpo_minutes``; a service that states none is shown as such;
* a declared dependency whose stated recovery time is longer than the service's own is listed as a conflict between two
  statements. It is a comparison of numbers the tenant wrote down, not a measurement of either service;
* an exercise is one person's record of a tabletop, restore test or failover test, with the recovery time and data loss
  that person states. It is compared with the objectives the service stated on the day the record was made.

No state is stored, nothing is scored, and "met" never means the service would recover in that time: it means the
figure one person recorded for one exercise was within the stated objective.
"""
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import one, rows

CONTINUITY_VERSION = "continuity-1.0"
SERVICE_CAP = 2_000
DEPENDENCY_CAP = 20_000
EXERCISES_SHOWN = 20
DEFAULT_DAYS, MAX_DAYS = 365, 1825

_SERVICES = """SELECT id::text AS id, external_id, name, owner, criticality, rto_minutes, rpo_minutes
               FROM business_services ORDER BY name, id LIMIT :n"""
_DEPENDENCIES = """SELECT service_id::text AS service_id, depends_on_id::text AS depends_on_id, redundant
                   FROM service_dependencies ORDER BY id LIMIT :n"""
# The latest record per service: one row each, read through the index on (service_id, held_on DESC, created_at DESC).
_LATEST = """SELECT DISTINCT ON (service_id) service_id::text AS service_id, id::text AS id, kind, held_on, scenario, recovery_minutes,
                    data_loss_minutes, rto_minutes_then, rpo_minutes_then, evidence_id::text AS evidence_id,
                    recorded_by::text AS recorded_by, created_at
             FROM continuity_exercises WHERE service_id = ANY(CAST(:s AS uuid[])) ORDER BY service_id, held_on DESC, created_at DESC"""
_OF_SERVICE = """SELECT id::text AS id, kind, held_on, scenario, recovery_minutes, data_loss_minutes, rto_minutes_then, rpo_minutes_then,
                        evidence_id::text AS evidence_id, note, recorded_by::text AS recorded_by, created_at
                 FROM continuity_exercises WHERE service_id = CAST(:s AS uuid) ORDER BY held_on DESC, created_at DESC LIMIT :n"""

CAUTION = ("Objectives are what the inventory states. An exercise result is one person's record of one exercise. 'met' means the "
           "recorded figure was within the objective stated at the time; it is not a measurement of how the service would recover.")


class ContinuityError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def _against(recorded: int | None, objective: int | None) -> str:
    if objective is None:
        return "no_objective_stated"
    if recorded is None:
        return "not_measured"
    return "met" if recorded <= objective else "not_met"


def judged(x: dict[str, Any], service: dict[str, Any]) -> dict[str, Any]:
    """An exercise record with what it says about each objective, as stated when it was recorded."""
    return {"id": x["id"], "kind": x["kind"], "held_on": x["held_on"], "scenario": x["scenario"], "recorded_by": x["recorded_by"],
            "recorded_at": x["created_at"], "evidence_id": x["evidence_id"], "note": x.get("note"),
            "recovery_time": {"recorded_minutes": x["recovery_minutes"], "objective_then": x["rto_minutes_then"],
                              "result": _against(x["recovery_minutes"], x["rto_minutes_then"])},
            "data_loss": {"recorded_minutes": x["data_loss_minutes"], "objective_then": x["rpo_minutes_then"],
                          "result": _against(x["data_loss_minutes"], x["rpo_minutes_then"])},
            "objectives_changed_since": (x["rto_minutes_then"], x["rpo_minutes_then"]) != (service["rto_minutes"], service["rpo_minutes"])}


def services(conn: Connection, within_days: int = DEFAULT_DAYS, today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(UTC).date()
    base = {"continuity_version": CONTINUITY_VERSION, "caution": CAUTION, "within_days": within_days,
            "read_limits": {"services": SERVICE_CAP, "dependencies": DEPENDENCY_CAP}}
    found = rows(conn, _SERVICES, n=SERVICE_CAP + 1)
    deps = rows(conn, _DEPENDENCIES, n=DEPENDENCY_CAP + 1)
    if len(found) > SERVICE_CAP or len(deps) > DEPENDENCY_CAP:
        return {**base, "complete": None, "services": [],
                "reason": "More services or dependencies than one request reads; nothing is judged on a part of them."}
    by_id = {s["id"]: s for s in found}
    latest = {x["service_id"]: x for x in rows(conn, _LATEST, s=list(by_id))} if by_id else {}
    out = []
    for s in found:
        conflicts, unknown = [], []
        for d in deps:
            if d["service_id"] != s["id"] or d["depends_on_id"] not in by_id:
                continue
            other = by_id[d["depends_on_id"]]
            if other["rto_minutes"] is None:
                unknown.append(other["name"])
            elif s["rto_minutes"] is not None and other["rto_minutes"] > s["rto_minutes"]:
                conflicts.append({"depends_on": other["name"], "its_stated_rto_minutes": other["rto_minutes"],
                                  "declared_redundant": bool(d["redundant"])})
        x = latest.get(s["id"])
        last = judged(x, s) if x else None
        age = (today - x["held_on"]).days if x else None
        out.append({"service": {k: s[k] for k in ("id", "external_id", "name", "owner", "criticality")},
                    "objectives": {"rto_minutes": s["rto_minutes"], "rpo_minutes": s["rpo_minutes"],
                                   "stated": "both" if s["rto_minutes"] is not None and s["rpo_minutes"] is not None
                                   else "none" if s["rto_minutes"] is None and s["rpo_minutes"] is None else "one"},
                    "dependencies_with_longer_stated_rto": sorted(conflicts, key=lambda c: c["depends_on"]),
                    "dependencies_without_stated_rto": sorted(unknown),
                    "last_exercise": last, "days_since_last_exercise": age,
                    "exercise": "none_recorded" if x is None else "within_period" if age is not None and age <= within_days else "older_than_period"})
    return {**base, "complete": True, "services": out,
            "totals": {"services": len(out), "both_objectives_stated": sum(1 for o in out if o["objectives"]["stated"] == "both"),
                       "no_objective_stated": sum(1 for o in out if o["objectives"]["stated"] == "none"),
                       "exercise_within_period": sum(1 for o in out if o["exercise"] == "within_period"),
                       "no_exercise_recorded": sum(1 for o in out if o["exercise"] == "none_recorded")}}


def service(conn: Connection, svc: dict[str, Any]) -> dict[str, Any]:
    s = {"id": str(svc["id"]), "rto_minutes": svc["rto_minutes"], "rpo_minutes": svc["rpo_minutes"]}
    found = rows(conn, _OF_SERVICE, s=s["id"], n=EXERCISES_SHOWN + 1)
    return {"continuity_version": CONTINUITY_VERSION, "caution": CAUTION,
            "service": {"id": s["id"], "external_id": svc["external_id"], "name": svc["name"]},
            "objectives": {"rto_minutes": svc["rto_minutes"], "rpo_minutes": svc["rpo_minutes"]},
            "exercises": [judged(x, s) for x in found[:EXERCISES_SHOWN]],
            "more_exercises_than_shown": len(found) > EXERCISES_SHOWN, "shown": EXERCISES_SHOWN}


def record(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None, today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(UTC).date()
    if body.held_on > today:
        raise ContinuityError("invalid_request", "An exercise is recorded after it was held: held_on is in the future.", 422)
    # A foreign key is checked without row-level security: both ids are looked up here, on the tenant's connection.
    svc = one(conn, "SELECT id, rto_minutes, rpo_minutes FROM business_services WHERE id = CAST(:s AS uuid)", s=body.service_id)
    if svc is None:
        raise ContinuityError("not_found", "Service not found.", 404)
    if body.evidence_id and one(conn, "SELECT 1 AS x FROM evidence WHERE id = CAST(:e AS uuid)", e=body.evidence_id) is None:
        raise ContinuityError("not_found", "Evidence not found.", 404)
    row = one(conn, """INSERT INTO continuity_exercises (tenant_id, service_id, kind, held_on, scenario, recovery_minutes, data_loss_minutes,
                                                         rto_minutes_then, rpo_minutes_then, evidence_id, note, recorded_by)
                       VALUES (:t, :s, :k, :h, :sc, :r, :d, :rto, :rpo, :e, :n, :a)
                       RETURNING id::text AS id, kind, held_on, scenario, recovery_minutes, data_loss_minutes, rto_minutes_then, rpo_minutes_then,
                                 evidence_id::text AS evidence_id, note, recorded_by::text AS recorded_by, created_at""",
              t=tenant_id, s=str(svc["id"]), k=body.kind, h=body.held_on, sc=body.scenario, r=body.recovery_minutes, d=body.data_loss_minutes,
              rto=svc["rto_minutes"], rpo=svc["rpo_minutes"], e=body.evidence_id, n=body.note, a=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="continuity.exercise.recorded", object_type="continuity_exercise",
          object_id=row["id"], correlation_id=request_id)
    return judged(row, {"rto_minutes": svc["rto_minutes"], "rpo_minutes": svc["rpo_minutes"]})
