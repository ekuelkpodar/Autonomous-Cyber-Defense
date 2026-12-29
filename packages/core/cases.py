"""Incident cases, evidence registration and signed evidence export."""
import hashlib
import hmac
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit, flush
from packages.core.db import execute, jdump, one, plain, rows, scalar
from packages.core.hashing import sha256_bytes
from packages.core.outbox import enqueue_projection
from packages.domain.contracts import EvidenceCreate, IncidentCreate

INCIDENT_TRANSITIONS = {
    "open": {"investigating", "closed"},
    "investigating": {"contained_simulated", "closed"},
    "contained_simulated": {"investigating", "closed"},
    "closed": set(),
}


class CaseError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def create_incident(conn: Connection, tenant_id: str, actor_id: str, body: IncidentCreate) -> dict[str, Any]:
    alert_ids = sorted(set(body.alert_ids))
    found = rows(conn, "SELECT id, title, asset_id FROM alerts WHERE id = ANY(CAST(:i AS uuid[]))", i=alert_ids)
    if len(found) != len(alert_ids):
        raise CaseError("not_found", "one or more alerts were not found", 404)
    inc = one(conn, """INSERT INTO incidents (tenant_id, title, severity, owner_id, summary)
                       VALUES (:t, :ti, :s, :o, :su) RETURNING *""",
              t=tenant_id, ti=body.title, s=body.severity, o=actor_id, su=body.summary) or {}
    execute(conn, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description, actor_id)
                     VALUES (:t, :i, now(), 'case', 'Incident opened', :a)""", t=tenant_id, i=inc["id"], a=actor_id)
    for a in found:
        execute(conn, "INSERT INTO incident_alerts (tenant_id, incident_id, alert_id) VALUES (:t, :i, :a)",
                t=tenant_id, i=inc["id"], a=a["id"])
        execute(conn, "UPDATE alerts SET status = 'acknowledged', updated_at = now(), version = version + 1 "
                      "WHERE id = :a AND status = 'open'", a=a["id"])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="incident.create", object_type="incident",
          object_id=str(inc["id"]), after={"title": body.title, "alerts": alert_ids}, evidence_refs=alert_ids)
    # The case and its links, and the alerts it acknowledged (an alert belongs to its asset).
    enqueue_projection(conn, tenant_id, [inc["id"], *(a["asset_id"] for a in found)])
    return inc


def set_incident_status(conn: Connection, tenant_id: str, actor_id: str, incident_id: str, status: str,
                        disposition: str | None, disposition_code: str | None = None) -> dict[str, Any]:
    # Locked: two changes at once would both pass the transition check on the same reading, and a closed incident
    # could end as "investigating".
    inc = one(conn, "SELECT * FROM incidents WHERE id = CAST(:i AS uuid) FOR UPDATE", i=incident_id)
    if inc is None:
        raise CaseError("not_found", "incident not found", 404)
    if status not in INCIDENT_TRANSITIONS.get(inc["status"], set()):
        raise CaseError("invalid_state", f"incident cannot move from {inc['status']} to {status}")
    out = one(conn, """UPDATE incidents SET status = :s, disposition = coalesce(:d, disposition),
                         disposition_code = coalesce(:dc, disposition_code),
                         updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, d=disposition, dc=disposition_code, i=inc["id"]) or {}
    execute(conn, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description, actor_id)
                     VALUES (:t, :i, now(), 'case', :d, :a)""",
            t=tenant_id, i=inc["id"], d=f"Status {inc['status']} -> {status}", a=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="incident.status", object_type="incident",
          object_id=str(inc["id"]), before={"status": inc["status"]},
          after={"status": status, **({"disposition_code": disposition_code} if disposition_code else {})})
    enqueue_projection(conn, tenant_id, [inc["id"]])
    return out


def incident_detail(conn: Connection, incident_id: str) -> dict[str, Any] | None:
    inc = one(conn, "SELECT * FROM incidents WHERE id = CAST(:i AS uuid)", i=incident_id)
    if inc is None:
        return None
    alerts = rows(conn, """SELECT a.*, s.name AS asset_name, s.external_id AS asset_external_id FROM alerts a
                           JOIN incident_alerts ia ON ia.alert_id = a.id JOIN assets s ON s.id = a.asset_id
                           WHERE ia.incident_id = :i ORDER BY a.created_at""", i=inc["id"])
    events = rows(conn, """SELECT DISTINCT e.id, e.event_id, e.source, e.observed_at, e.ingested_at, e.event_class,
                                  e.outcome, e.severity, e.evidence_ref, e.classification, e.asset_id
                           FROM events e JOIN alert_events ae ON ae.event_id = e.id
                           JOIN incident_alerts ia ON ia.alert_id = ae.alert_id WHERE ia.incident_id = :i""",
                  i=inc["id"])
    timeline = [{"at": e["observed_at"], "kind": "event", "source_type": "observed",
                 "description": f"{e['event_class']} {e['outcome'] or ''} ({e['source']})".strip(),
                 "ref_type": "event", "ref_id": str(e["id"]), "evidence_ref": e["evidence_ref"]} for e in events]
    timeline += [{"at": a["created_at"], "kind": "alert", "source_type": "inferred",
                  "description": f"Alert: {a['title']} [{a['rule_id']}@{a['rule_version']}]",
                  "ref_type": "alert", "ref_id": str(a["id"]), "evidence_ref": None} for a in alerts]
    timeline += [{"at": t["at"], "kind": t["kind"], "source_type": "recorded", "description": t["description"],
                  "ref_type": t["ref_type"], "ref_id": t["ref_id"], "evidence_ref": None}
                 for t in rows(conn, "SELECT * FROM incident_timeline WHERE incident_id = :i", i=inc["id"])]
    # Entries with the same time keep one order between reads, and so between two exports of the same case.
    timeline.sort(key=lambda x: (x["at"], x["kind"], x["ref_type"] or "", str(x["ref_id"] or ""), x["description"]))
    return {**inc, "alerts": alerts, "timeline": timeline,
            "evidence": rows(conn, "SELECT id, uri, sha256, collected_at, classification, description, valid_until, "
                                   "size_bytes FROM evidence WHERE incident_id = :i ORDER BY created_at", i=inc["id"]),
            "plans": rows(conn, "SELECT id, action_type, state, expires_at, approval_digest, requested_by, created_at "
                                "FROM action_plans WHERE incident_id = :i ORDER BY created_at", i=inc["id"]),
            "agent_runs": rows(conn, "SELECT id, task_type, status, provider, created_at FROM agent_runs "
                                     "WHERE incident_id = :i ORDER BY created_at", i=inc["id"])}


def register_evidence(conn: Connection, tenant_id: str, actor_id: str, body: EvidenceCreate,
                      artifacts_dir: str) -> dict[str, Any]:
    if body.content_text is None and not (body.uri and body.sha256):
        raise CaseError("invalid_request", "provide content_text, or both uri and sha256", 422)
    if body.incident_id and scalar(conn, "SELECT status FROM incidents WHERE id = CAST(:i AS uuid)", i=body.incident_id) == "closed":
        raise CaseError("invalid_state", "This incident is closed; evidence cannot be added to it.")
    if body.incident_id and not scalar(conn, "SELECT 1 FROM incidents WHERE id = CAST(:i AS uuid)", i=body.incident_id):
        raise CaseError("not_found", "incident not found", 404)
    path = size = None
    sha, uri = body.sha256, body.uri
    if body.content_text is not None:
        data = body.content_text.encode()
        sha = sha256_bytes(data)
        if body.sha256 and body.sha256 != sha:
            raise CaseError("hash_mismatch", "supplied sha256 does not match content", 422)
        d = Path(artifacts_dir) / str(tenant_id) / "evidence"
        d.mkdir(parents=True, exist_ok=True)
        (d / sha).write_bytes(data)
        path, size, uri = str(d / sha), len(data), uri or f"artifact://evidence/{sha}"
    now = datetime.now(UTC)
    ev = one(conn, """INSERT INTO evidence (tenant_id, uri, sha256, collected_at, classification, custody,
                        valid_until, incident_id, description, content_path, size_bytes)
                      VALUES (:t, :u, :h, :c, :cl, CAST(:cu AS jsonb), :vu, :i, :d, :p, :s) RETURNING *""",
             t=tenant_id, u=uri, h=sha, c=now, cl=body.classification,
             cu=jdump([{"at": now, "actor_id": actor_id, "action": "registered"}]),
             vu=body.valid_until, i=body.incident_id, d=body.description, p=path, s=size) or {}
    if body.incident_id:
        execute(conn, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description, ref_type,
                           ref_id, actor_id) VALUES (:t, :i, now(), 'evidence', :d, 'evidence', :r, :a)""",
                t=tenant_id, i=body.incident_id, d=f"Evidence registered (sha256 {sha[:12]}...)",
                r=str(ev["id"]), a=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="evidence.register", object_type="evidence",
          object_id=str(ev["id"]), after={"sha256": sha, "uri": uri})
    return ev


def sign_manifest(manifest_bytes: bytes, key: str) -> str:
    return hmac.new(key.encode(), manifest_bytes, hashlib.sha256).hexdigest()


def export_incident(conn: Connection, tenant_id: str, tenant_slug: str, actor_id: str, incident_id: str,
                    artifacts_dir: str, signing_key: str) -> dict[str, Any]:
    """Build a zip bundle with a manifest of sha256 checksums and an HMAC signature over the
    manifest. Every query runs under the caller's tenant RLS scope."""
    detail = incident_detail(conn, incident_id)
    if detail is None:
        raise CaseError("not_found", "incident not found", 404)
    alert_ids = [str(a["id"]) for a in detail["alerts"]]
    events = rows(conn, """SELECT e.* FROM events e WHERE e.id IN
                           (SELECT event_id FROM alert_events WHERE alert_id = ANY(CAST(:a AS uuid[])))
                           ORDER BY e.observed_at, e.id""", a=alert_ids)
    for e in events:
        e.pop("search", None)
    plans = rows(conn, "SELECT * FROM action_plans WHERE incident_id = CAST(:i AS uuid) ORDER BY created_at",
                 i=incident_id)
    object_ids = [incident_id, *alert_ids, *[str(p["id"]) for p in plans],
                  *[str(e["id"]) for e in detail["evidence"]]]
    flush(conn)      # the bundle holds this request's own entries too
    audit_rows = rows(conn, "SELECT * FROM audit_log WHERE object_id = ANY(:o) ORDER BY seq", o=object_ids)
    files: dict[str, bytes] = {
        "incident.json": jdump({k: v for k, v in detail.items() if k not in ("alerts", "evidence", "plans")}).encode(),
        "alerts.json": jdump(detail["alerts"]).encode(),
        "events.json": jdump(events).encode(),
        "evidence.json": jdump(detail["evidence"]).encode(),
        "plans.json": jdump(plans).encode(),
        "audit.json": jdump(audit_rows).encode(),
    }
    for ev in rows(conn, "SELECT sha256, content_path FROM evidence WHERE incident_id = CAST(:i AS uuid) "
                         "AND content_path IS NOT NULL", i=incident_id):
        p = Path(ev["content_path"])
        if p.is_file():
            files[f"artifacts/{ev['sha256']}"] = p.read_bytes()
    return write_bundle(conn, tenant_id, tenant_slug, actor_id, files, artifacts_dir, signing_key,
                        incident_id=incident_id,
                        note="Plans in this bundle are simulations. Nothing was executed against external systems.")


def write_bundle(conn: Connection, tenant_id: str, tenant_slug: str, actor_id: str, files: dict[str, bytes],
                 artifacts_dir: str, signing_key: str, *, note: str, incident_id: str | None = None,
                 kind: str = "incident", extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Zip ``files`` with a manifest of sha256 checksums and an HMAC signature over the manifest. ``extra`` adds named
    entries to the manifest (what the bundle covers); it cannot replace one of the manifest's own."""
    manifest = {"format": "acip-evidence-export-1", "kind": kind, "tenant_id": str(tenant_id), "tenant": tenant_slug,
                "incident_id": incident_id, "generated_at": datetime.now(UTC).isoformat(),
                "generated_by": str(actor_id), "note": note,
                "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(files.items())}}
    manifest.update({k: v for k, v in plain(extra or {}).items() if k not in manifest})
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=1).encode()
    signature = sign_manifest(manifest_bytes, signing_key)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
        z.writestr("manifest.json", manifest_bytes)
        z.writestr("manifest.sig", signature)
    d = Path(artifacts_dir) / str(tenant_id) / "exports"
    d.mkdir(parents=True, exist_ok=True)
    row = one(conn, """INSERT INTO exports (tenant_id, incident_id, actor_id, path, manifest, signature, kind)
                       VALUES (:t, CAST(:i AS uuid), :a, '', CAST(:m AS jsonb), :s, :k) RETURNING id""",
              t=tenant_id, i=incident_id, a=actor_id, m=jdump(manifest), s=signature, k=kind) or {}
    path = d / f"{row['id']}.zip"
    path.write_bytes(buf.getvalue())
    execute(conn, "UPDATE exports SET path = :p WHERE id = :i", p=str(path), i=row["id"])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="export.create", object_type="export",
          object_id=str(row["id"]), after=plain(manifest["files"]), evidence_refs=[incident_id] if incident_id else [])
    return {"id": str(row["id"]), "manifest": manifest, "signature": signature,
            "signature_algorithm": "HMAC-SHA256 over manifest.json", "path": str(path)}


def verify_bundle(zip_bytes: bytes, signing_key: str | None = None) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as z:
        manifest_bytes = z.read("manifest.json")
        manifest = json.loads(manifest_bytes)
        problems = []
        listed = z.namelist()
        # A name that occurs twice: this reader would take the last entry and another tool the first.
        problems += [f"file occurs more than once {n}" for n in sorted({n for n in listed if listed.count(n) > 1})]
        names = set(listed) - {"manifest.json", "manifest.sig"}
        for name, meta in manifest["files"].items():
            if name not in names:
                problems.append(f"missing file {name}")
            elif sha256_bytes(z.read(name)) != meta["sha256"]:
                problems.append(f"hash mismatch {name}")
            elif name.startswith("artifacts/") and name.removeprefix("artifacts/") != meta["sha256"]:
                # An artifact is filed under the hash recorded when it was registered. Content that no longer has that
                # hash was changed where it was stored, before the bundle was made.
                problems.append(f"artifact content does not match its recorded hash {name}")
        for extra in names - set(manifest["files"]):
            problems.append(f"unlisted file {extra}")
        sig_ok = None
        if signing_key is not None:
            sig_ok = hmac.compare_digest(z.read("manifest.sig").decode(), sign_manifest(manifest_bytes, signing_key))
            if not sig_ok:
                problems.append("manifest signature invalid")
    # Without the key only the files were compared with the manifest inside the same archive: someone who rewrote both
    # would pass. That is not a pass; it is "nothing found, origin not checked".
    ok = False if problems else True if sig_ok else None
    return {"ok": ok, "problems": problems, "signature_checked": sig_ok is not None,
            "note": None if sig_ok is not None else "The manifest's HMAC was not checked (no key given). The files match the manifest "
                    "in this archive, which someone who rewrote both would also achieve. Not a pass.",
            "files": len(manifest["files"]), "tenant_id": manifest["tenant_id"]}
