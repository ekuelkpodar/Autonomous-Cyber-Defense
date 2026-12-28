"""Control and obligation catalog, evidence links, exceptions, reviews and the compliance export.

Rules that keep a missing or stale record from ever reading as a pass:
- a control's status is derived on every read (``packages.compliance.status``); nothing is stored;
- evidence counts only after a second person accepted the link, and only inside its validity period;
- evidence without a validity period cannot be linked to a control at all;
- stored evidence whose content no longer matches its recorded hash is not counted.
"""
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Connection
from sqlalchemy.exc import IntegrityError

from packages.compliance.status import RULES_VERSION, STATES, control_gap, control_status, obligation_status
from packages.core.audit import audit, flush
from packages.core.cases import CaseError, write_bundle
from packages.core.db import execute, jdump, one, rows, scalar
from packages.core.hashing import sha256_bytes, sha256_json
from packages.core.outbox import enqueue, enqueue_projection
from packages.domain.contracts import (
    ComplianceImport,
    ControlCountermeasureLink,
    ControlEvidenceLink,
    ControlExceptionCreate,
    ObligationReview,
    ReviewDecision,
)

MAX_EXCEPTION_DAYS = 366
DISCLAIMER = ("Statuses describe the evidence on file for each control. They are mapping coverage for "
              "review by a qualified person, not a certification or a guarantee of compliance.")


def _now(conn: Connection) -> datetime:
    return scalar(conn, "SELECT now()")


def _integrity(sha: str, content_path: str | None) -> bool | None:
    """None = content is held elsewhere (URI + hash only), so it cannot be re-checked here."""
    if not content_path:
        return None
    p = Path(content_path)
    return p.is_file() and sha256_bytes(p.read_bytes()) == sha


# ---- import ---------------------------------------------------------------------------------
def import_catalog(conn: Connection, tenant_id: str, actor_id: str | None, body: ComplianceImport) -> dict[str, Any]:
    """Load one control catalog and its obligations. A (reference, version) pair is immutable:
    re-importing the same content is a no-op, and different content under the same version is
    reported as a conflict instead of silently replacing reviewed material."""
    out = {"controls": {"created": 0, "unchanged": 0, "conflict": 0},
           "obligations": {"created": 0, "unchanged": 0, "conflict": 0},
           "mappings_created": 0, "problems": []}
    prov = {"source": "compliance-import", "note": body.note}
    for c in body.controls:
        h = sha256_json(c.model_dump(mode="json"))
        have = one(conn, """SELECT provenance->>'record_hash' AS h FROM controls
                            WHERE framework = :f AND framework_version = :v AND control_ref = :r""",
                   f=body.framework, v=body.framework_version, r=c.control_ref)
        if have:
            key = "unchanged" if have["h"] == h else "conflict"
            out["controls"][key] += 1
            if key == "conflict":
                out["problems"].append(f"control {c.control_ref}: content differs from the stored "
                                       f"{body.framework_version} record; import it under a new framework_version")
            continue
        execute(conn, """INSERT INTO controls (tenant_id, framework, framework_version, control_ref, title,
                           description, source_url, owner, data_label, provenance)
                         VALUES (:t, :f, :v, :r, :ti, :d, :u, :o, :dl, CAST(:p AS jsonb))""",
                t=tenant_id, f=body.framework, v=body.framework_version, r=c.control_ref, ti=c.title,
                d=c.description, u=c.source_url, o=c.owner, dl=body.data_label, p=jdump({**prov, "record_hash": h}))
        out["controls"]["created"] += 1
    refs = {r["control_ref"]: r["id"] for r in rows(
        conn, "SELECT id, control_ref FROM controls WHERE framework = :f AND framework_version = :v",
        f=body.framework, v=body.framework_version)}
    for o in body.obligations:
        h = sha256_json(o.model_dump(mode="json", exclude={"requires"}))
        have = one(conn, """SELECT id, provenance->>'record_hash' AS h FROM obligations
                            WHERE obligation_ref = :r AND obligation_version = :v""",
                   r=o.obligation_ref, v=o.obligation_version)
        if have and have["h"] != h:
            out["obligations"]["conflict"] += 1
            out["problems"].append(f"obligation {o.obligation_ref}: content differs from the stored "
                                   f"{o.obligation_version} record; import it under a new obligation_version")
            continue
        if have:
            oid = have["id"]
            out["obligations"]["unchanged"] += 1
        else:
            oid = scalar(conn, """INSERT INTO obligations (tenant_id, obligation_ref, obligation_version, title, kind,
                                    jurisdiction, source_url, citation, effective_date, scope, owner, data_label, provenance)
                                  VALUES (:t, :r, :v, :ti, :k, :j, :u, :c, :e, :s, :o, :dl, CAST(:p AS jsonb))
                                  RETURNING id""",
                         t=tenant_id, r=o.obligation_ref, v=o.obligation_version, ti=o.title, k=o.kind,
                         j=o.jurisdiction, u=o.source_url, c=o.citation, e=o.effective_date, s=o.scope, o=o.owner,
                         dl=body.data_label, p=jdump({**prov, "record_hash": h}))
            out["obligations"]["created"] += 1
        for ref in sorted(set(o.requires)):
            if ref not in refs:
                out["problems"].append(f"obligation {o.obligation_ref}: unknown control {ref}; mapping skipped")
                continue
            out["mappings_created"] += execute(
                conn, """INSERT INTO obligation_controls (tenant_id, obligation_id, control_id)
                         VALUES (:t, :o, :c) ON CONFLICT DO NOTHING""", t=tenant_id, o=oid, c=refs[ref])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="compliance.import", object_type="control_catalog",
          object_id=f"{body.framework}@{body.framework_version}",
          after={k: out[k] for k in ("controls", "obligations", "mappings_created")})
    enqueue(conn, tenant_id, "graph.project", dedup_key="graph.project")
    return out


# ---- read -----------------------------------------------------------------------------------
def _links(conn: Connection, control_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
    by: dict[str, list[dict[str, Any]]] = {}
    for r in rows(conn, """SELECT ce.id, ce.control_id, ce.evidence_id, ce.result, ce.note, ce.review_status,
                                  ce.submitted_by, ce.reviewed_by, ce.reviewed_at, ce.review_comment, ce.created_at,
                                  e.valid_until, e.sha256, e.uri, e.description, e.classification, e.collected_at,
                                  e.content_path
                           FROM control_evidence ce JOIN evidence e ON e.id = ce.evidence_id
                           WHERE CAST(:c AS uuid) IS NULL OR ce.control_id = CAST(:c AS uuid)
                           ORDER BY ce.created_at""", c=control_id):
        path = r.pop("content_path")
        r["integrity_ok"] = _integrity(r["sha256"], path) if r["review_status"] == "accepted" else None
        by.setdefault(str(r["control_id"]), []).append(r)
    return by


def _exceptions(conn: Connection, control_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
    by: dict[str, list[dict[str, Any]]] = {}
    for r in rows(conn, """SELECT id, control_id, reason, expires_at, review_status, submitted_by, reviewed_by,
                                  reviewed_at, review_comment, created_at FROM control_exceptions
                           WHERE CAST(:c AS uuid) IS NULL OR control_id = CAST(:c AS uuid)
                           ORDER BY created_at""", c=control_id):
        by.setdefault(str(r["control_id"]), []).append(r)
    return by


def list_controls(conn: Connection, now: datetime | None = None, status: str | None = None,
                  framework: str | None = None) -> list[dict[str, Any]]:
    now = now or _now(conn)
    links, excs = _links(conn), _exceptions(conn)
    out = []
    for c in rows(conn, """SELECT c.id, c.framework, c.framework_version, c.control_ref, c.title, c.owner,
                                  c.data_label, c.source_url, c.created_at,
                                  (SELECT count(*) FROM obligation_controls oc WHERE oc.control_id = c.id
                                     AND oc.mapping_status = 'reviewed') AS reviewed_obligations
                           FROM controls c WHERE CAST(:f AS text) IS NULL OR c.framework = :f
                           ORDER BY c.framework, c.framework_version, c.control_ref""", f=framework):
        li = links.get(str(c["id"]), [])
        row = {**c, **control_status(li, excs.get(str(c["id"]), []), now), "evidence_links": len(li),
               "pending_reviews": sum(1 for x in li if x["review_status"] == "pending")}
        if status is None or row["status"] == status:
            out.append(row)
    return out


def control_detail(conn: Connection, control_id: str, now: datetime | None = None) -> dict[str, Any] | None:
    c = one(conn, "SELECT * FROM controls WHERE id = CAST(:i AS uuid)", i=control_id)
    if c is None:
        return None
    now = now or _now(conn)
    links = _links(conn, control_id).get(str(c["id"]), [])
    excs = _exceptions(conn, control_id).get(str(c["id"]), [])
    for li in links:
        li["expired"] = li["valid_until"] is not None and li["valid_until"] <= now
    for e in excs:
        e["expired"] = e["expires_at"] <= now
    return {**c, **control_status(links, excs, now), "evaluated_at": now, "evidence": links, "exceptions": excs,
            "assets": rows(conn, """SELECT a.id, a.external_id, a.name FROM control_assets ca
                                   JOIN assets a ON a.id = ca.asset_id WHERE ca.control_id = :c
                                   ORDER BY a.external_id""", c=c["id"]),
            "countermeasures": rows(conn, """SELECT cc.id, m.external_id, m.label, m.tactic, cc.note, cc.review_status,
                                                   cc.submitted_by, cc.reviewed_by, cc.reviewed_at, cc.review_comment
                                            FROM control_countermeasures cc
                                            JOIN countermeasures m ON m.id = cc.countermeasure_id
                                            WHERE cc.control_id = :c AND cc.review_status <> 'withdrawn'
                                            ORDER BY m.external_id, cc.created_at""", c=c["id"]),
            "countermeasure_note": COUNTERMEASURE_NOTE,
            "obligations": rows(conn, """SELECT o.id, o.obligation_ref, o.obligation_version, o.title, o.kind,
                                               oc.mapping_status FROM obligation_controls oc
                                        JOIN obligations o ON o.id = oc.obligation_id
                                        WHERE oc.control_id = :c ORDER BY o.obligation_ref""", c=c["id"])}


def list_obligations(conn: Connection, now: datetime | None = None,
                     controls: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """`controls` may be passed by a caller that has just derived them for the same moment, to avoid deriving twice."""
    now = now or _now(conn)
    statuses = {str(c["id"]): c["status"] for c in (controls if controls is not None else list_controls(conn, now))}
    maps: dict[str, list[dict[str, Any]]] = {}
    for m in rows(conn, "SELECT obligation_id, control_id, mapping_status FROM obligation_controls"):
        maps.setdefault(str(m["obligation_id"]), []).append(m)
    out = []
    for o in rows(conn, "SELECT * FROM obligations ORDER BY obligation_ref, obligation_version"):
        ms = maps.get(str(o["id"]), [])
        reviewed = [statuses[str(m["control_id"])] for m in ms if m["mapping_status"] == "reviewed"]
        out.append({**o, **obligation_status(o["applicability"], reviewed, len(ms) - len(reviewed)),
                    "mapped_controls": len(ms), "reviewed_mappings": len(reviewed)})
    return out


def obligation_detail(conn: Connection, obligation_id: str, now: datetime | None = None) -> dict[str, Any] | None:
    now = now or _now(conn)
    o = next((x for x in list_obligations(conn, now) if str(x["id"]) == obligation_id.lower()), None)
    if o is None:
        return None
    by_id = {str(c["id"]): c for c in list_controls(conn, now)}
    o["controls"] = [{**by_id[str(m["control_id"])], "mapping_status": m["mapping_status"]} for m in rows(
        conn, "SELECT control_id, mapping_status FROM obligation_controls WHERE obligation_id = :o", o=o["id"])]
    o["controls"].sort(key=lambda c: c["control_ref"])
    o["evaluated_at"] = now
    return o


def summary(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or _now(conn)
    controls, obligations = list_controls(conn, now), list_obligations(conn, now)
    count = lambda items, states: {s: sum(1 for i in items if i["status"] == s) for s in states}  # noqa: E731
    return {"evaluated_at": now, "rules_version": RULES_VERSION, "disclaimer": DISCLAIMER,
            "controls": {"total": len(controls), "by_status": count(controls, STATES),
                         "mapped_to_reviewed_obligation": sum(1 for c in controls if c["reviewed_obligations"]),
                         "pending_evidence_reviews": sum(c["pending_reviews"] for c in controls)},
            "obligations": {"total": len(obligations), "by_status": count(obligations, (*STATES, "not_applicable")),
                            "applicability_not_reviewed": sum(1 for o in obligations
                                                              if o["applicability"] == "not_reviewed")}}


def asset_control_gaps(conn: Connection, now: datetime | None = None) -> dict[str, dict[str, Any]]:
    """Per asset: the control-gap value from the controls that apply to it, and until when it holds."""
    now = now or _now(conn)
    controls = {str(c["id"]): c for c in list_controls(conn, now)}
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for r in rows(conn, "SELECT control_id, asset_id FROM control_assets"):
        by_asset.setdefault(str(r["asset_id"]), []).append(controls[str(r["control_id"])])
    out = {}
    for asset_id, cs in by_asset.items():
        counted = [c for c in cs if c["status"] in ("pass", "fail", "exception")]
        until = min((c["status_valid_until"] for c in counted if c["status_valid_until"]), default=None)
        out[asset_id] = {**control_gap([c["status"] for c in cs]), "valid_until": until,
                         "controls": sorted(f"{c['control_ref']}={c['status']}" for c in cs)}
    return out


# ---- write ----------------------------------------------------------------------------------
def _control(conn: Connection, control_id: str) -> dict[str, Any]:
    c = one(conn, "SELECT id, control_ref FROM controls WHERE id = CAST(:i AS uuid)", i=control_id)
    if c is None:
        raise CaseError("not_found", "Control not found.", 404)
    return c


def set_control_assets(conn: Connection, tenant_id: str, actor_id: str, control_id: str,
                       asset_ids: list[str]) -> dict[str, Any]:
    """Replace the set of assets a control applies to."""
    c = _control(conn, control_id)
    wanted = sorted({a.lower() for a in asset_ids})
    found = {str(r["id"]) for r in rows(conn, "SELECT id FROM assets WHERE id = ANY(CAST(:i AS uuid[]))", i=wanted)}
    if found != set(wanted):
        raise CaseError("not_found", "One or more assets were not found.", 404)
    before = sorted(str(r["asset_id"]) for r in rows(
        conn, "SELECT asset_id FROM control_assets WHERE control_id = :c", c=c["id"]))
    execute(conn, "DELETE FROM control_assets WHERE control_id = :c AND NOT (asset_id = ANY(CAST(:i AS uuid[])))",
            c=c["id"], i=wanted)
    for a in wanted:
        execute(conn, """INSERT INTO control_assets (tenant_id, control_id, asset_id, assigned_by)
                         VALUES (:t, :c, CAST(:a AS uuid), :u) ON CONFLICT DO NOTHING""",
                t=tenant_id, c=c["id"], a=a, u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control.assets.set", object_type="control",
          object_id=str(c["id"]), before={"assets": before}, after={"assets": wanted})
    _recompute(conn, tenant_id, [c["id"], *before, *wanted])
    return control_detail(conn, str(c["id"])) or {}


def _recompute(conn: Connection, tenant_id: str, changed: list[Any]) -> None:
    """Risk is recomputed for the tenant (a control's status reaches every asset it applies to); the
    graph only for the records that changed."""
    enqueue(conn, tenant_id, "risk.recompute", dedup_key="risk.recompute")
    enqueue_projection(conn, tenant_id, changed)


def link_evidence(conn: Connection, tenant_id: str, actor_id: str, control_id: str,
                  body: ControlEvidenceLink) -> dict[str, Any]:
    c = _control(conn, control_id)
    ev = one(conn, "SELECT id, valid_until FROM evidence WHERE id = CAST(:i AS uuid)", i=body.evidence_id)
    if ev is None:
        raise CaseError("not_found", "Evidence not found.", 404)
    if ev["valid_until"] is None:
        raise CaseError("validity_required", "Evidence needs a validity period (valid_until) before it can "
                                             "support a control. Register it again with one.", 422)
    try:
        with conn.begin_nested():
            link = one(conn, """INSERT INTO control_evidence (tenant_id, control_id, evidence_id, result, note, submitted_by)
                                VALUES (:t, :c, :e, :r, :n, :a) RETURNING *""",
                       t=tenant_id, c=c["id"], e=ev["id"], r=body.result, n=body.note, a=actor_id) or {}
    except IntegrityError:
        raise CaseError("conflict", "This evidence is already linked to this control.") from None
    _custody(conn, ev["id"], actor_id, f"submitted for control {c['control_ref']} ({body.result})")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control.evidence.submit", object_type="control",
          object_id=str(c["id"]), after={"link": str(link["id"]), "result": body.result},
          evidence_refs=[str(ev["id"])])
    return link


def _custody(conn: Connection, evidence_id: Any, actor_id: str, action: str) -> None:
    execute(conn, """UPDATE evidence SET custody = custody || CAST(:c AS jsonb), updated_at = now(),
                       version = version + 1 WHERE id = :i""",
            i=evidence_id, c=jdump([{"at": datetime.now(UTC), "actor_id": actor_id, "action": action}]))


def _review(conn: Connection, tenant_id: str, actor_id: str, table: str, what: str, row_id: str,
            body: ReviewDecision) -> tuple[dict[str, Any], str]:
    """Shared review step: only pending items, and never by the person who submitted them."""
    row = one(conn, f"SELECT * FROM {table} WHERE id = CAST(:i AS uuid) FOR UPDATE", i=row_id)  # noqa: S608
    if row is None:
        raise CaseError("not_found", f"{what} not found.", 404)
    if row["review_status"] != "pending":
        raise CaseError("invalid_state", f"This {what.lower()} was already {row['review_status']}.")
    if str(row["submitted_by"]) == str(actor_id):
        audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"{table}.review", object_type=table,
              object_id=str(row["id"]), decision="deny", reason="reviewer is the submitter")
        return row, "self_review_refused"
    status = "accepted" if body.decision == "accept" else "rejected"
    return row, status


def review_link(conn: Connection, tenant_id: str, actor_id: str, link_id: str,
                body: ReviewDecision) -> tuple[dict[str, Any], str]:
    row, status = _review(conn, tenant_id, actor_id, "control_evidence", "Evidence link", link_id, body)
    if status == "self_review_refused":
        return row, status
    ev = one(conn, "SELECT id, sha256, content_path FROM evidence WHERE id = :i", i=row["evidence_id"]) or {}
    if status == "accepted" and _integrity(ev["sha256"], ev["content_path"]) is False:
        audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control_evidence.review",
              object_type="control_evidence", object_id=str(row["id"]), decision="deny",
              reason="stored evidence does not match its recorded hash", evidence_refs=[str(ev["id"])])
        return row, "integrity_check_failed"
    out = one(conn, """UPDATE control_evidence SET review_status = :s, reviewed_by = :a, reviewed_at = now(),
                         review_comment = :c, updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, a=actor_id, c=body.comment, i=row["id"]) or {}
    _custody(conn, ev["id"], actor_id, f"control evidence link {status}")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control_evidence.review",
          object_type="control_evidence", object_id=str(row["id"]), before={"review_status": "pending"},
          after={"review_status": status}, evidence_refs=[str(ev["id"])])
    _recompute(conn, tenant_id, [row["control_id"], ev["id"]])
    return out, status


COUNTERMEASURE_NOTE = ("A link says which D3FEND countermeasure this control is meant to implement. It is your "
                       "organisation's own statement, reviewed by a second person. It does not show that the "
                       "countermeasure is in place or effective: that is what the control's status and its evidence are for.")


def link_countermeasure(conn: Connection, tenant_id: str, actor_id: str, control_id: str,
                        body: ControlCountermeasureLink) -> dict[str, Any]:
    c = _control(conn, control_id)
    m = one(conn, "SELECT id, external_id FROM countermeasures WHERE external_id = :e", e=body.countermeasure)
    if m is None:
        raise CaseError("not_found", "That countermeasure is not in the loaded D3FEND subset.", 404)
    try:
        with conn.begin_nested():
            link = one(conn, """INSERT INTO control_countermeasures (tenant_id, control_id, countermeasure_id, note, submitted_by)
                                VALUES (:t, :c, :m, :n, :a) RETURNING *""",
                       t=tenant_id, c=c["id"], m=m["id"], n=body.note, a=actor_id) or {}
    except IntegrityError:
        raise CaseError("conflict", "This countermeasure is already linked to this control, or a link is awaiting review.") from None
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control.countermeasure.submit", object_type="control",
          object_id=str(c["id"]), after={"link": str(link["id"]), "countermeasure": m["external_id"]})
    return link


def review_countermeasure_link(conn: Connection, tenant_id: str, actor_id: str, link_id: str,
                               body: ReviewDecision) -> tuple[dict[str, Any], str]:
    row, status = _review(conn, tenant_id, actor_id, "control_countermeasures", "Countermeasure link", link_id, body)
    if status == "self_review_refused":
        return row, status
    out = one(conn, """UPDATE control_countermeasures SET review_status = :s, reviewed_by = :a, reviewed_at = now(),
                         review_comment = :c, updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, a=actor_id, c=body.comment, i=row["id"]) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control_countermeasures.review",
          object_type="control_countermeasures", object_id=str(row["id"]), before={"review_status": "pending"},
          after={"review_status": status})
    enqueue_projection(conn, tenant_id, [row["control_id"]])
    return out, status


def withdraw_countermeasure_link(conn: Connection, tenant_id: str, actor_id: str, link_id: str) -> dict[str, Any]:
    """Take back a pending or accepted link (for example one that turned out to be wrong)."""
    row = one(conn, "SELECT * FROM control_countermeasures WHERE id = CAST(:i AS uuid) FOR UPDATE", i=link_id)
    if row is None:
        raise CaseError("not_found", "Countermeasure link not found.", 404)
    if row["review_status"] not in ("pending", "accepted"):
        raise CaseError("invalid_state", f"This countermeasure link was already {row['review_status']}.")
    out = one(conn, """UPDATE control_countermeasures SET review_status = 'withdrawn', updated_at = now(),
                         version = version + 1 WHERE id = :i RETURNING *""", i=row["id"]) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control.countermeasure.withdraw",
          object_type="control_countermeasures", object_id=str(row["id"]),
          before={"review_status": row["review_status"]}, after={"review_status": "withdrawn"})
    enqueue_projection(conn, tenant_id, [row["control_id"]])
    return out


def attach_linked_controls(conn: Connection, techniques: list[dict[str, Any]], now: datetime | None = None) -> None:
    """Add to every countermeasure of every technique the tenant's controls linked to it (accepted
    links only), each with its current derived status. A countermeasure without a linked control gets
    an empty list, which means "no control linked", not "not in place"."""
    wanted = sorted({c["external_id"] for t in techniques for c in t.get("countermeasures") or []})
    by_cm: dict[str, list[dict[str, Any]]] = {}
    if wanted:
        linked = rows(conn, """SELECT m.external_id, cc.control_id FROM control_countermeasures cc
                               JOIN countermeasures m ON m.id = cc.countermeasure_id
                               WHERE cc.review_status = 'accepted' AND m.external_id = ANY(:w)""", w=wanted)
        details: dict[str, dict[str, Any] | None] = {}
        for r in linked:
            cid = str(r["control_id"])
            if cid not in details:
                details[cid] = control_detail(conn, cid, now)
            d = details[cid]
            if d:
                by_cm.setdefault(r["external_id"], []).append({
                    "id": d["id"], "control_ref": d["control_ref"], "title": d["title"], "status": d["status"],
                    "reason": d["reason"]})
    for t in techniques:
        for c in t.get("countermeasures") or []:
            c["linked_controls"] = sorted(by_cm.get(c["external_id"], []), key=lambda x: x["control_ref"])


def request_exception(conn: Connection, tenant_id: str, actor_id: str, control_id: str,
                      body: ControlExceptionCreate) -> dict[str, Any]:
    c = _control(conn, control_id)
    now = _now(conn)
    if body.expires_at.tzinfo is None:
        raise CaseError("invalid_request", "expires_at needs a time zone.", 422)
    if not now < body.expires_at <= now + timedelta(days=MAX_EXCEPTION_DAYS):
        raise CaseError("invalid_request", f"An exception must expire in the future and within "
                                           f"{MAX_EXCEPTION_DAYS} days.", 422)
    row = one(conn, """INSERT INTO control_exceptions (tenant_id, control_id, reason, expires_at, submitted_by)
                       VALUES (:t, :c, :r, :e, :a) RETURNING *""",
              t=tenant_id, c=c["id"], r=body.reason, e=body.expires_at, a=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control.exception.request", object_type="control",
          object_id=str(c["id"]), after={"exception": str(row["id"]), "expires_at": body.expires_at})
    return row


def review_exception(conn: Connection, tenant_id: str, actor_id: str, exception_id: str,
                     body: ReviewDecision) -> tuple[dict[str, Any], str]:
    row, status = _review(conn, tenant_id, actor_id, "control_exceptions", "Exception", exception_id, body)
    if status == "self_review_refused":
        return row, status
    out = one(conn, """UPDATE control_exceptions SET review_status = :s, reviewed_by = :a, reviewed_at = now(),
                         review_comment = :c, updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, a=actor_id, c=body.comment, i=row["id"]) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="control_exceptions.review",
          object_type="control_exceptions", object_id=str(row["id"]), before={"review_status": "pending"},
          after={"review_status": status})
    _recompute(conn, tenant_id, [row["control_id"]])
    return out, status


def review_obligation(conn: Connection, tenant_id: str, actor_id: str, obligation_id: str,
                      body: ObligationReview) -> dict[str, Any]:
    """Record a person's applicability decision and which control mappings they reviewed.
    ``reviewed_control_ids`` is the complete reviewed set: mappings left out go back to draft."""
    o = one(conn, "SELECT * FROM obligations WHERE id = CAST(:i AS uuid) FOR UPDATE", i=obligation_id)
    if o is None:
        raise CaseError("not_found", "Obligation not found.", 404)
    mapped = {str(m["control_id"]) for m in rows(
        conn, "SELECT control_id FROM obligation_controls WHERE obligation_id = :o", o=o["id"])}
    wanted = {i.lower() for i in body.reviewed_control_ids}
    if not wanted <= mapped:
        raise CaseError("invalid_request", "reviewed_control_ids contains a control that is not mapped to "
                                           "this obligation.", 422)
    execute(conn, """UPDATE obligations SET applicability = :a, applicability_rationale = :r, reviewed_by = :u,
                       reviewed_at = now(), updated_at = now(), version = version + 1 WHERE id = :i""",
            a=body.applicability, r=body.rationale, u=actor_id, i=o["id"])
    execute(conn, """UPDATE obligation_controls SET
                       mapping_status = CASE WHEN control_id = ANY(CAST(:w AS uuid[])) THEN 'reviewed' ELSE 'draft' END,
                       reviewed_by = CASE WHEN control_id = ANY(CAST(:w AS uuid[])) THEN CAST(:u AS uuid) END,
                       reviewed_at = CASE WHEN control_id = ANY(CAST(:w AS uuid[])) THEN now() END,
                       updated_at = now(), version = version + 1 WHERE obligation_id = :o""",
            w=sorted(wanted), u=actor_id, o=o["id"])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="obligation.review", object_type="obligation",
          object_id=str(o["id"]), before={"applicability": o["applicability"]},
          after={"applicability": body.applicability, "reviewed_controls": sorted(wanted)})
    enqueue_projection(conn, tenant_id, [o["id"]])
    return obligation_detail(conn, str(o["id"])) or {}


# ---- export ---------------------------------------------------------------------------------
def export_compliance(conn: Connection, tenant_id: str, tenant_slug: str, actor_id: str, artifacts_dir: str,
                      signing_key: str) -> dict[str, Any]:
    """Signed bundle of the catalog, review records, statuses as evaluated now, and the evidence
    that was accepted for a control. Everything is read under the caller's tenant RLS scope."""
    now = _now(conn)
    controls = [control_detail(conn, str(c["id"]), now) for c in list_controls(conn, now)]
    by_id = {str(c["id"]): c for c in controls if c}
    obligations = list_obligations(conn, now)
    for o in obligations:
        o["controls"] = [{"control_id": m["control_id"], "control_ref": by_id[str(m["control_id"])]["control_ref"],
                          "mapping_status": m["mapping_status"], "status": by_id[str(m["control_id"])]["status"]}
                         for m in rows(conn, """SELECT control_id, mapping_status FROM obligation_controls
                                                WHERE obligation_id = :o ORDER BY control_id""", o=o["id"])]
    ids = [str(c["id"]) for c in controls if c] + [str(o["id"]) for o in obligations if o]
    link_ids = [str(li["id"]) for c in controls if c for li in c["evidence"]]
    exc_ids = [str(e["id"]) for c in controls if c for e in c["exceptions"]]
    flush(conn)      # the bundle holds this request's own entries too
    files: dict[str, bytes] = {
        "summary.json": jdump(summary(conn, now)).encode(),
        "controls.json": jdump(controls).encode(),
        "obligations.json": jdump(obligations).encode(),
        "audit.json": jdump(rows(conn, "SELECT * FROM audit_log WHERE object_id = ANY(:o) ORDER BY seq",
                                 o=ids + link_ids + exc_ids)).encode(),
    }
    for ev in rows(conn, """SELECT DISTINCT e.sha256, e.content_path FROM evidence e
                            JOIN control_evidence ce ON ce.evidence_id = e.id
                            WHERE ce.review_status = 'accepted' AND e.content_path IS NOT NULL"""):
        p = Path(ev["content_path"])
        if p.is_file():
            files[f"artifacts/{ev['sha256']}"] = p.read_bytes()
    return write_bundle(conn, tenant_id, tenant_slug, actor_id, files, artifacts_dir, signing_key,
                        kind="compliance", note=DISCLAIMER + f" Evaluated at {now.isoformat()}.")
