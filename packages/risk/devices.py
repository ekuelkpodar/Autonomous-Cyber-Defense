"""Device compliance as an operator-supplied export states it (capability 023).

An operator exports the device list of a device-management system into the neutral format below and uploads it. Only
allow-listed fields are kept: a device reference, platform, OS version, the system's own compliant flag, encryption,
passcode and last check-in. No user name, phone number, serial number, location or app list is read.

Format ``acip-device-compliance-1``:
``{"format", "source", "exported_at", "devices": [{"device_id", "platform", "os_version", "compliant", "encrypted",
"passcode_set", "last_check_in"}]}``

The view shows the export with the newest ``exported_at``, with its age. "Compliant" is the exporting system's
statement under its own policy; this platform evaluates no policy, contacts no device and manages none.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.engine import Connection

from packages.connectors import opdocs
from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

FORMAT = "acip-device-compliance-1"
PARSER_VERSION = "device-compliance-1.0"
MAX_DEVICES = 20_000
SHOWN = 100
DEFAULT_STALE_DAYS, MAX_STALE_DAYS = 30, 365
PLATFORMS = ("ios", "android", "other")

CAUTION = ("What one export of a device-management system states, at the age shown. 'Compliant' is that system's own statement under its "
           "own policy. No device is contacted or managed, and a device the export does not list is not known here.")


def parse(content: str) -> tuple[str, str, datetime, list[dict[str, Any]]]:
    digest, doc, entries = opdocs.load(content, FORMAT, "devices", MAX_DEVICES)
    source, exported_at = opdocs.text(doc, "source", "The document", 100), opdocs.moment(doc, "exported_at", "The document")
    out, seen = [], set()
    for n, d in enumerate(entries, 1):
        where = f"Device {n}"
        ref = opdocs.text(d, "device_id", where, 200)
        if ref in seen:
            raise opdocs.DocumentError("invalid_entry", f"{where} repeats the device_id of an earlier device.")
        seen.add(ref)
        out.append({"device_ref": ref, "platform": opdocs.choice(d, "platform", where, PLATFORMS),
                    "os_version": opdocs.text(d, "os_version", where, 50, required=False),
                    "compliant": opdocs.flag(d, "compliant", where, required=True), "encrypted": opdocs.flag(d, "encrypted", where),
                    "passcode_set": opdocs.flag(d, "passcode_set", where),
                    "last_check_in": opdocs.moment(d, "last_check_in", where, required=False)})
    return digest, source or "", exported_at or datetime.now(UTC), out


def store(conn: Connection, tenant_id: str, actor_id: str, content: str, request_id: str | None) -> dict[str, Any]:
    digest, source, exported_at, devices = parse(content)
    row = one(conn, """INSERT INTO device_compliance_imports (tenant_id, source, exported_at, device_count, file_sha256, parser_version,
                                                              imported_by)
                       VALUES (:t, :s, :e, :n, :d, :v, :by)
                       RETURNING id::text AS id, source, exported_at, device_count, file_sha256, created_at""",
              t=tenant_id, s=source, e=exported_at, n=len(devices), d=digest, v=PARSER_VERSION, by=actor_id) or {}
    execute_many(conn, """INSERT INTO device_compliance_records (tenant_id, import_id, device_ref, platform, os_version, compliant, encrypted,
                                                                 passcode_set, last_check_in)
                          VALUES (:t, :i, :device_ref, :platform, :os_version, :compliant, :encrypted, :passcode_set, :last_check_in)""",
                 [{"t": tenant_id, "i": row["id"], **d} for d in devices])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="device_compliance.imported", object_type="device_compliance_import",
          object_id=row["id"], correlation_id=request_id)
    newest = one(conn, "SELECT id::text AS id FROM device_compliance_imports ORDER BY exported_at DESC, created_at DESC, id LIMIT 1") or {}
    return {**row, "parser_version": PARSER_VERSION, "is_the_newest_export": newest.get("id") == row["id"],
            "kept": "device reference, platform, OS version, compliant, encrypted, passcode set, last check-in"}


_TOTALS = """SELECT count(*) AS devices, count(*) FILTER (WHERE compliant) AS compliant, count(*) FILTER (WHERE NOT compliant) AS not_compliant,
                    count(*) FILTER (WHERE encrypted IS FALSE) AS stated_not_encrypted,
                    count(*) FILTER (WHERE encrypted IS NULL) AS encryption_not_stated,
                    count(*) FILTER (WHERE passcode_set IS FALSE) AS stated_without_passcode,
                    count(*) FILTER (WHERE last_check_in IS NULL) AS check_in_not_stated,
                    count(*) FILTER (WHERE last_check_in < :cut) AS check_in_older_than_period
             FROM device_compliance_records WHERE import_id = CAST(:i AS uuid)"""
_ATTENTION = """SELECT device_ref, platform, os_version, compliant, encrypted, passcode_set, last_check_in FROM device_compliance_records
                WHERE import_id = CAST(:i AS uuid) AND (NOT compliant OR encrypted IS FALSE OR passcode_set IS FALSE OR last_check_in < :cut)
                ORDER BY compliant, device_ref LIMIT :n"""


def overview(conn: Connection, stale_days: int = DEFAULT_STALE_DAYS, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"parser_version": PARSER_VERSION, "format": FORMAT, "caution": CAUTION, "stale_days": stale_days}
    imp = one(conn, """SELECT id::text AS id, source, exported_at, device_count, file_sha256, created_at FROM device_compliance_imports
                       ORDER BY exported_at DESC, created_at DESC, id LIMIT 1""")
    if imp is None:
        return {**base, "export": None, "totals": None, "devices": [], "state": "no_export_imported"}
    # Check-in age is measured against the export's own time: the export is the only clock the records share.
    cut = imp["exported_at"] - timedelta(days=stale_days)
    found = rows(conn, _ATTENTION, i=imp["id"], cut=cut, n=SHOWN + 1)
    totals = one(conn, _TOTALS, i=imp["id"], cut=cut) or {}
    return {**base, "state": "export_shown", "export": {**imp, "age_days": (now - imp["exported_at"]).days}, "totals": totals,
            "devices": found[:SHOWN], "more_devices_than_shown": len(found) > SHOWN,
            "devices_listed": "not compliant, stated not encrypted or without passcode, or last check-in older than the period before the export"}
