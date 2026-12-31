"""Custody chain of an evidence record (capability 072): append-only entries, read back in order.

Three things are recorded after registration, each with the server's time and the person who did it:

* ``accessed``: the record was read through ``GET /evidence/{id}``. Other reads (a list, a summary run that cites the
  record, an export) are in the audit log, not here;
* ``transferred``: a person states who holds the item now. This is that person's statement; nothing confirms the hand-over;
* a check of the copy this platform holds against the digest the record was registered with: ``copy_matches``,
  ``copy_differs``, ``copy_missing`` (a copy was stored and the file is gone) or ``copy_not_held`` (the record was
  registered with a location and a digest only, so there is nothing here to check).

Only ``copy_matches`` is a pass, and only for the copy held here at that moment: it says the bytes on this platform's disk
have the registered digest, not that the original was collected properly or is what its description says.
"""
import hashlib
from pathlib import Path
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import execute, one, rows

CUSTODY_VERSION = "evidence-custody-1.0"
ENTRY_CAP = 1_000
_CHUNK = 1 << 20

WORDING = ("A custody entry is a record made by this platform or a statement by the person named. 'copy matches' means the copy "
           "held here had the registered digest when it was checked; it does not show how the original was collected. A record "
           "registered with a location and a digest only has no copy here and cannot be checked.")


def note_access(conn: Connection, tenant_id: str, actor_id: str, evidence_id: str) -> None:
    execute(conn, "INSERT INTO evidence_custody (tenant_id, evidence_id, actor_id, action) VALUES (:t, :e, :a, 'accessed')",
            t=tenant_id, e=evidence_id, a=actor_id)


def transfer(conn: Connection, tenant_id: str, actor_id: str, ev: dict[str, Any], holder: str, note: str | None,
             request_id: str | None) -> dict[str, Any]:
    row = one(conn, """INSERT INTO evidence_custody (tenant_id, evidence_id, actor_id, action, holder, note)
                       VALUES (:t, :e, :a, 'transferred', :h, :n) RETURNING id, created_at, action, holder, note, actor_id""",
              t=tenant_id, e=str(ev["id"]), a=actor_id, h=holder, n=note) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="evidence.custody.transferred", object_type="evidence",
          object_id=str(ev["id"]), correlation_id=request_id)
    return row


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def check(conn: Connection, tenant_id: str, actor_id: str, ev: dict[str, Any], artifacts_dir: str, request_id: str | None) -> dict[str, Any]:
    """Compare the copy held here with the registered digest and record the outcome. The path is the one the server
    stored at registration, and it is used only when it lies inside this tenant's evidence directory."""
    observed = None
    if not ev.get("content_path"):
        action = "copy_not_held"
    else:
        home = (Path(artifacts_dir) / str(tenant_id) / "evidence").resolve()
        path = Path(ev["content_path"]).resolve()
        if home not in path.parents or not path.is_file():
            action = "copy_missing"
        else:
            observed = _digest(path)
            action = "copy_matches" if observed == ev["sha256"] else "copy_differs"
    row = one(conn, """INSERT INTO evidence_custody (tenant_id, evidence_id, actor_id, action, observed_sha256)
                       VALUES (:t, :e, :a, :x, :o) RETURNING id, created_at, action, observed_sha256, actor_id""",
              t=tenant_id, e=str(ev["id"]), a=actor_id, x=action, o=observed) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"evidence.custody.{action}", object_type="evidence",
          object_id=str(ev["id"]), correlation_id=request_id)
    return {**row, "registered_sha256": ev["sha256"], "pass": True if action == "copy_matches" else False if action != "copy_not_held" else None}


def _holder(holders: list[dict[str, Any]], ev: dict[str, Any]) -> dict[str, Any]:
    if not holders:
        return {"holder": "this platform, as registered", "since": ev["created_at"], "stated_by": None}
    return {"holder": holders[-1]["holder"], "since": holders[-1]["created_at"], "stated_by": holders[-1]["actor_id"]}


def _last(last: dict[str, Any] | None) -> dict[str, Any]:
    if last is None:
        return {"state": "never_checked", "pass": None}
    return {"state": last["action"], "at": last["created_at"], "by": last["actor_id"],
            "pass": True if last["action"] == "copy_matches" else None if last["action"] == "copy_not_held" else False}


def chain(conn: Connection, ev: dict[str, Any]) -> dict[str, Any]:
    found = rows(conn, """SELECT id, created_at, action, actor_id, holder, note, observed_sha256 FROM evidence_custody
                          WHERE evidence_id = CAST(:e AS uuid) ORDER BY created_at, id LIMIT :n""", e=str(ev["id"]), n=ENTRY_CAP + 1)
    complete = len(found) <= ENTRY_CAP
    found = found[:ENTRY_CAP]
    checks = [r for r in found if r["action"].startswith("copy_")]
    holders = [r for r in found if r["action"] == "transferred"]
    last = checks[-1] if checks else None
    return {
        "custody_version": CUSTODY_VERSION, "wording": WORDING,
        "evidence": {"id": str(ev["id"]), "sha256": ev["sha256"], "uri": ev["uri"], "collected_at": ev["collected_at"],
                     "copy_held_here": bool(ev.get("content_path")), "incident_id": ev.get("incident_id")},
        "registered": (ev.get("custody") or [None])[0],
        "entries": found,
        # A capped read says so and judges nothing on the part it did not read.
        "complete": True if complete else None, "read_limits": {"entries": ENTRY_CAP},
        "current_holder": None if not complete else _holder(holders, ev),
        "last_check": None if not complete else _last(last),
        "counts": {"accessed": sum(1 for r in found if r["action"] == "accessed"), "transferred": len(holders), "checks": len(checks)},
    }
