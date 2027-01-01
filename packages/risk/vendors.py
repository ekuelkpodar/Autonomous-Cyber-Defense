"""Third-party records, assessments with sources, and their review (capability 068).

A vendor is a supplier the tenant names. An assessment is the tenant's own conclusion about one vendor, valid until a
date, and it must name at least one evidence record as its source (a questionnaire, a report, a contract clause held as
evidence). It counts for nothing until a person other than its author has reviewed it.

The state of a vendor is derived on each read from its newest assessment and is never stored. Every state other than
``accepted`` is explicit, and ``accepted`` means two people of the tenant recorded that conclusion from the named
sources: it is not a certification of the vendor and says nothing the sources do not.
"""
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

VENDORS_VERSION = "vendor-assessment-1.0"
VENDOR_CAP = 2_000
MAX_SOURCES = 20
HISTORY_SHOWN = 20

CAUTION = ("An assessment is the tenant's own conclusion from the sources it names, reviewed by a second person. It is not a "
           "certification of the vendor, and the platform contacted no vendor and checked no source's content.")

_VENDORS = "SELECT id::text AS id, external_id, name, provides, criticality FROM vendors ORDER BY name, id LIMIT :n"
_COLUMNS = """a.id::text AS id, a.vendor_id::text AS vendor_id, a.conclusion, a.summary, a.valid_until, a.assessed_by::text AS assessed_by,
              a.created_at, a.review_decision, a.reviewed_by::text AS reviewed_by, a.reviewed_at, a.review_comment, a.version"""
_LATEST = f"""SELECT DISTINCT ON (a.vendor_id) {_COLUMNS} FROM vendor_assessments a
              WHERE a.vendor_id = ANY(CAST(:v AS uuid[])) ORDER BY a.vendor_id, a.created_at DESC"""  # noqa: S608
_OF_VENDOR = f"SELECT {_COLUMNS} FROM vendor_assessments a WHERE a.vendor_id = CAST(:v AS uuid) ORDER BY a.created_at DESC LIMIT :n"  # noqa: S608
_SOURCES = """SELECT s.assessment_id::text AS assessment_id, e.id::text AS evidence_id, e.sha256, e.description, e.valid_until,
                     (e.valid_until IS NOT NULL AND e.valid_until < now()) AS expired
              FROM vendor_assessment_sources s JOIN evidence e ON e.id = s.evidence_id
              WHERE s.assessment_id = ANY(CAST(:a AS uuid[])) ORDER BY s.assessment_id, e.id"""


class VendorError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def state(a: dict[str, Any] | None, sources: list[dict[str, Any]], today: date) -> str:
    """Derived, never stored. Only ``accepted`` is a pass."""
    if a is None:
        return "not_assessed"
    if a["review_decision"] is None:
        return "awaiting_review"
    if a["review_decision"] == "rejected":
        return "review_rejected"
    if a["valid_until"] < today:
        return "assessment_expired"
    if not sources or any(s["expired"] for s in sources):
        return "source_expired"
    return "accepted"


def _shown(a: dict[str, Any], sources: list[dict[str, Any]], today: date) -> dict[str, Any]:
    return {"id": a["id"], "conclusion": a["conclusion"], "summary": a["summary"], "valid_until": a["valid_until"], "assessed_by": a["assessed_by"],
            "assessed_at": a["created_at"], "version": a["version"],
            "review": None if a["review_decision"] is None else {"decision": a["review_decision"], "by": a["reviewed_by"], "at": a["reviewed_at"],
                                                                 "comment": a["review_comment"]},
            "sources": [{k: s[k] for k in ("evidence_id", "sha256", "description", "expired")} for s in sources],
            "state": state(a, sources, today)}


def _sources(conn: Connection, ids: list[str]) -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for s in rows(conn, _SOURCES, a=ids) if ids else []:
        out.setdefault(s["assessment_id"], []).append(s)
    return out


def overview(conn: Connection, today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(UTC).date()
    base = {"vendors_version": VENDORS_VERSION, "caution": CAUTION, "read_limits": {"vendors": VENDOR_CAP}}
    found = rows(conn, _VENDORS, n=VENDOR_CAP + 1)
    if len(found) > VENDOR_CAP:
        return {**base, "complete": None, "vendors": [], "reason": f"More than {VENDOR_CAP} vendors; nothing is judged on a part of them."}
    latest = {a["vendor_id"]: a for a in rows(conn, _LATEST, v=[v["id"] for v in found])} if found else {}
    sources = _sources(conn, [a["id"] for a in latest.values()])
    out = []
    for v in found:
        a = latest.get(v["id"])
        out.append({"vendor": v, "state": state(a, sources.get(a["id"], []) if a else [], today),
                    "latest_assessment": _shown(a, sources.get(a["id"], []), today) if a else None})
    states = ("accepted", "awaiting_review", "review_rejected", "assessment_expired", "source_expired", "not_assessed")
    return {**base, "complete": True, "vendors": out, "totals": {"vendors": len(out), **{s: sum(1 for o in out if o["state"] == s) for s in states}}}


def detail(conn: Connection, vendor: dict[str, Any], today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(UTC).date()
    found = rows(conn, _OF_VENDOR, v=str(vendor["id"]), n=HISTORY_SHOWN + 1)
    sources = _sources(conn, [a["id"] for a in found[:HISTORY_SHOWN]])
    return {"vendors_version": VENDORS_VERSION, "caution": CAUTION,
            "vendor": {k: (str(vendor[k]) if k == "id" else vendor[k]) for k in ("id", "external_id", "name", "provides", "criticality")},
            "assessments": [_shown(a, sources.get(a["id"], []), today) for a in found[:HISTORY_SHOWN]],
            "more_assessments_than_shown": len(found) > HISTORY_SHOWN}


def put_vendor(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None) -> tuple[dict[str, Any], bool]:
    had = one(conn, "SELECT id FROM vendors WHERE external_id = :e FOR UPDATE", e=body.external_id)
    if had:
        row = one(conn, """UPDATE vendors SET name = :n, provides = :p, criticality = :c, recorded_by = :a, updated_at = now(), version = version + 1
                           WHERE external_id = :e RETURNING id::text AS id, external_id, name, provides, criticality, version""",
                  e=body.external_id, n=body.name, p=body.provides, c=body.criticality, a=actor_id) or {}
    else:
        row = one(conn, """INSERT INTO vendors (tenant_id, external_id, name, provides, criticality, recorded_by) VALUES (:t, :e, :n, :p, :c, :a)
                           RETURNING id::text AS id, external_id, name, provides, criticality, version""",
                  t=tenant_id, e=body.external_id, n=body.name, p=body.provides, c=body.criticality, a=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="vendor.updated" if had else "vendor.created", object_type="vendor",
          object_id=row["id"], correlation_id=request_id)
    return row, not had


def assess(conn: Connection, tenant_id: str, actor_id: str, vendor: dict[str, Any], body: Any, request_id: str | None,
           today: date | None = None) -> dict[str, Any]:
    today = today or datetime.now(UTC).date()
    if body.valid_until < today:
        raise VendorError("invalid_request", "valid_until is in the past.", 422)
    wanted = sorted(set(body.evidence_ids))
    # A foreign key is checked without row-level security: every source is looked up on the tenant's connection.
    found = rows(conn, "SELECT id::text AS id FROM evidence WHERE id = ANY(CAST(:e AS uuid[]))", e=wanted)
    if len(found) != len(wanted):
        raise VendorError("not_found", "Evidence not found.", 404)
    a = one(conn, """INSERT INTO vendor_assessments (tenant_id, vendor_id, conclusion, summary, valid_until, assessed_by)
                     VALUES (:t, :v, :c, :s, :u, :a) RETURNING id::text AS id""",
            t=tenant_id, v=str(vendor["id"]), c=body.conclusion, s=body.summary, u=body.valid_until, a=actor_id) or {}
    execute_many(conn, "INSERT INTO vendor_assessment_sources (tenant_id, assessment_id, evidence_id) VALUES (:t, :a, :e)",
                 [{"t": tenant_id, "a": a["id"], "e": e} for e in wanted])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="vendor.assessment.submitted", object_type="vendor_assessment",
          object_id=a["id"], correlation_id=request_id)
    return detail(conn, vendor, today)["assessments"][0]


def review(conn: Connection, tenant_id: str, actor_id: str, assessment_id: str, decision: str, comment: str | None,
           request_id: str | None) -> dict[str, Any]:
    a = one(conn, "SELECT id, assessed_by::text AS assessed_by, review_decision FROM vendor_assessments WHERE id = CAST(:i AS uuid) FOR UPDATE",
            i=assessment_id)
    if a is None:
        raise VendorError("not_found", "Assessment not found.", 404)
    if a["assessed_by"] == str(actor_id):
        raise VendorError("self_review", "The author of an assessment cannot review it.", 403)
    if a["review_decision"] is not None:
        raise VendorError("already_reviewed", "This assessment has been reviewed; submit a new one to change the conclusion.")
    row = one(conn, """UPDATE vendor_assessments SET review_decision = :d, reviewed_by = :a, reviewed_at = now(), review_comment = :c,
                         updated_at = now(), version = version + 1 WHERE id = CAST(:i AS uuid)
                       RETURNING id::text AS id, review_decision, reviewed_by::text AS reviewed_by, reviewed_at""",
              d=decision, a=actor_id, c=comment, i=assessment_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"vendor.assessment.{decision}", object_type="vendor_assessment",
          object_id=row["id"], correlation_id=request_id)
    return row
