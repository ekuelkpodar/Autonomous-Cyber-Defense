"""Retention: delete tenant data that is older than the period the tenant set, and nothing else.

Defaults are conservative. A tenant with no settings, or a period left empty, keeps everything.
A run is a dry run unless ``apply`` is given. Each kind has a lower bound, so a typo cannot delete
recent data. What a run may remove:

* events: imported more than ``events_days`` ago AND not evidence for any alert. An event an alert
  was built on is kept for as long as the alert exists, whatever its age.
* exports: evidence bundles and compliance exports created more than ``exports_days`` ago, the
  database row and the file. An incident's bundle can be exported again from the incident.
* quarantine: records a person marked resolved more than ``quarantine_resolved_days`` ago.
  Unresolved records are never removed.

What it never touches: the audit log (a run adds an entry to it), alerts, incidents, evidence,
findings, inventory and reference data. Backups are outside this job; deleted rows remain in
older backups.

Legal hold: a tenant administrator can place the tenant under legal hold, with a reason. While it
is on, a run deletes nothing for that tenant, whatever its periods say and however it was started,
and the scheduler does not queue one. The periods are kept, so releasing the hold resumes them.

Who runs it: ``scripts/retention.py --apply`` from the operator's scheduler, or the worker once a
day per tenant when the operator sets ``ACIP_RETENTION_SCHEDULE=daily`` (off by default). Never a
request.
"""
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows, scalar

RETENTION_VERSION = "retention-1.1"
SCHEDULE_INTERVAL_SECONDS = 24 * 3600
HOLD_REASON_MIN, HOLD_REASON_MAX = 10, 500
_STATE = ("legal_hold", "legal_hold_reason", "legal_hold_by", "legal_hold_at", "last_run_at", "last_run")
FIELDS = ("events_days", "exports_days", "quarantine_resolved_days")
MIN_DAYS = {"events_days": 30, "exports_days": 30, "quarantine_resolved_days": 7}
MAX_DAYS = 3650
BATCH = 5000
MAX_ROWS_PER_RUN = 100_000


def get_settings(conn: Connection, lock: bool = False) -> dict[str, Any]:
    """``lock`` holds the row until the transaction ends: a hold or a period set meanwhile waits for it."""
    row = one(conn, f"SELECT {', '.join((*FIELDS, *_STATE))}, updated_at, version FROM retention_settings"  # noqa: S608
                    f"{' FOR UPDATE' if lock else ''}")
    return row or {**dict.fromkeys((*FIELDS, *_STATE)), "legal_hold": False, "updated_at": None, "version": 0}


def set_legal_hold(conn: Connection, tenant_id: str, user_id: str | None, active: bool, reason: str) -> dict[str, Any]:
    """Place or release the hold. The reason is required both ways and goes to the audit log; the
    stored reason is the one given when the hold was placed. Periods are not touched."""
    reason = (reason or "").strip()
    if not HOLD_REASON_MIN <= len(reason) <= HOLD_REASON_MAX:
        raise ValueError(f"a reason of {HOLD_REASON_MIN} to {HOLD_REASON_MAX} characters is required")
    before = get_settings(conn)
    if bool(before["legal_hold"]) == active:
        raise ValueError("the legal hold is already " + ("in place" if active else "released"))
    execute(conn, """INSERT INTO retention_settings (tenant_id, legal_hold, legal_hold_reason, legal_hold_by, legal_hold_at, updated_by)
                     VALUES (:t, :h, :r, :u, now(), :u)
                     ON CONFLICT (tenant_id) DO UPDATE SET legal_hold = EXCLUDED.legal_hold,
                       legal_hold_reason = EXCLUDED.legal_hold_reason, legal_hold_by = EXCLUDED.legal_hold_by,
                       legal_hold_at = now(), updated_by = EXCLUDED.updated_by, updated_at = now(),
                       version = retention_settings.version + 1""",
            t=tenant_id, h=active, r=reason if active else None, u=user_id)
    audit(conn, tenant_id=tenant_id, actor_id=user_id, action="retention.legal_hold", object_type="tenant",
          object_id=tenant_id, reason=reason, before={"legal_hold": bool(before["legal_hold"])}, after={"legal_hold": active})
    return get_settings(conn)


def set_settings(conn: Connection, tenant_id: str, user_id: str | None, values: dict[str, int | None]) -> dict[str, Any]:
    for k in FIELDS:
        v = values.get(k)
        if v is not None and not MIN_DAYS[k] <= v <= MAX_DAYS:
            raise ValueError(f"{k} must be empty or between {MIN_DAYS[k]} and {MAX_DAYS}")
    execute(conn, """INSERT INTO retention_settings (tenant_id, events_days, exports_days, quarantine_resolved_days, updated_by)
                     VALUES (:t, :e, :x, :q, :u)
                     ON CONFLICT (tenant_id) DO UPDATE SET events_days = EXCLUDED.events_days,
                       exports_days = EXCLUDED.exports_days, quarantine_resolved_days = EXCLUDED.quarantine_resolved_days,
                       updated_by = EXCLUDED.updated_by, updated_at = now(), version = retention_settings.version + 1""",
            t=tenant_id, e=values.get("events_days"), x=values.get("exports_days"),
            q=values.get("quarantine_resolved_days"), u=user_id)
    return get_settings(conn)


def _capped(conn: Connection, sql: str, cap: int, **params: Any) -> dict[str, Any]:
    """Count at most ``cap`` + 1 rows, so a preview never scans without bound."""
    n = int(scalar(conn, f"SELECT count(*) FROM ({sql} LIMIT :cap) q", cap=cap + 1, **params) or 0)  # noqa: S608
    return {"count": min(n, cap), "more": n > cap}


def run_retention(conn: Connection, tenant_id: str, apply: bool = False, now: datetime | None = None,
                  max_rows: int = MAX_ROWS_PER_RUN, batch: int = BATCH) -> dict[str, Any]:
    """Report what is due, and delete it when ``apply`` is true, inside the caller's transaction.

    With ``apply`` the report carries ``files``: export files whose rows were deleted. Remove them
    with ``remove_files`` only after the transaction has committed, so a rollback leaves no row
    pointing at a missing file."""
    now = now or datetime.now(UTC)
    # A run that deletes holds the settings row: a legal hold placed meanwhile is answered only after the run has
    # ended, and a run that starts after a hold sees it. Without this a hold could be confirmed while a run went on.
    s = get_settings(conn, lock=apply)
    held = bool(s["legal_hold"])
    requested, apply = apply, apply and not held          # under legal hold a run is always a dry run
    report: dict[str, Any] = {"retention_version": RETENTION_VERSION, "applied": apply, "as_of": now.isoformat(),
                              "legal_hold": held, "settings": {k: s[k] for k in FIELDS}, "kinds": {}, "files": []}
    if held:
        report["note"] = ("legal hold: nothing was deleted" if requested else
                          "legal hold: nothing will be deleted while it is in place; the counts show what the periods alone would remove")

    def kind(name: str, days: int | None, due_sql: str,
             extra: Callable[[datetime], dict[str, Any]] | None = None) -> dict[str, Any] | None:
        if days is None:
            report["kinds"][name] = {"enabled": False, "due": 0, "deleted": 0, "note": "no period set: everything is kept"}
            return None
        cutoff = now - timedelta(days=days)
        due = _capped(conn, due_sql, max_rows, c=cutoff)
        entry = {"enabled": True, "days": days, "cutoff": cutoff.isoformat(), "due": due["count"],
                 "more_than_one_run": due["more"], "deleted": 0, **(extra(cutoff) if extra else {})}
        report["kinds"][name] = entry
        return {"cutoff": cutoff, "entry": entry}

    due_events = """SELECT e.id FROM events e WHERE e.ingested_at < :c
                    AND NOT EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_id = e.id)"""
    ev = kind("events", s["events_days"], due_events, lambda cutoff: {
        "kept_as_alert_evidence": _capped(conn, """SELECT 1 FROM events e WHERE e.ingested_at < :c
            AND EXISTS (SELECT 1 FROM alert_events ae WHERE ae.event_id = e.id)""", max_rows, c=cutoff)["count"]})
    if ev and apply:
        while ev["entry"]["deleted"] < max_rows:
            n = execute(conn, f"DELETE FROM events WHERE id IN ({due_events} ORDER BY e.ingested_at LIMIT :n)",  # noqa: S608
                        c=ev["cutoff"], n=min(batch, max_rows - ev["entry"]["deleted"]))
            ev["entry"]["deleted"] += n
            if n == 0:
                break

    ex = kind("exports", s["exports_days"], "SELECT id FROM exports WHERE created_at < :c")
    if ex and apply:
        gone = rows(conn, """DELETE FROM exports WHERE id IN (SELECT id FROM exports WHERE created_at < :c
                                                              ORDER BY created_at LIMIT :n) RETURNING path""",
                    c=ex["cutoff"], n=max_rows)
        ex["entry"]["deleted"] = len(gone)
        report["files"] = [g["path"] for g in gone if g["path"]]

    qu = kind("quarantine", s["quarantine_resolved_days"], "SELECT id FROM quarantine WHERE resolved AND updated_at < :c",
              lambda cutoff: {"unresolved_never_deleted": True})
    if qu and apply:
        qu["entry"]["deleted"] = execute(conn, """DELETE FROM quarantine WHERE id IN (
            SELECT id FROM quarantine WHERE resolved AND updated_at < :c ORDER BY updated_at LIMIT :n)""",
                                         c=qu["cutoff"], n=max_rows)

    deleted = {k: v["deleted"] for k, v in report["kinds"].items()}
    if apply and any(deleted.values()):
        audit(conn, tenant_id=tenant_id, actor_id=None, action="retention.run", object_type="tenant", object_id=tenant_id,
              reason=f"{RETENTION_VERSION}: deleted {deleted}; periods {report['settings']}", after={"deleted": deleted})
    if apply:
        more = sorted(k for k, v in report["kinds"].items() if v.get("more_than_one_run"))
        execute(conn, "UPDATE retention_settings SET last_run_at = :n, last_run = CAST(:r AS jsonb)", n=now,
                r=jdump({"deleted": deleted, "more_remaining": more, "retention_version": RETENTION_VERSION}))
    return report


def remove_files(report: dict[str, Any], artifacts_dir: str, tenant_id: str) -> int:
    """Unlink the export files of rows a committed run deleted. Only files inside this tenant's
    export directory are touched; anything else in the list is left alone and counted as skipped."""
    base = (Path(artifacts_dir) / str(tenant_id) / "exports").resolve()
    removed = skipped = 0
    for raw in report.pop("files", []):
        path = Path(raw).resolve()
        if path.parent != base or path.suffix != ".zip":
            skipped += 1
            continue
        try:
            path.unlink()
            removed += 1
        except FileNotFoundError:
            pass
    report["kinds"].get("exports", {}).update(files_removed=removed, files_skipped=skipped)
    return removed
