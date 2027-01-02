"""File classifications from a vendor's export, set against the hashes the inventory states (capability 013).

An operator uploads a list of file digests with the verdict a vendor's product gave each. No file is held, opened,
executed or submitted anywhere, and nothing is fetched. Only the digest, the verdict and a family name are kept.

Format ``acip-file-classifications-1``:
``{"format", "vendor", "exported_at", "classifications": [{"sha256", "verdict", "family"}]}``

The view takes each vendor's newest export and shows the software components whose *stated* SHA-256 equals a digest
that export classifies as malicious or suspicious. A component hash is a statement (the artifact is not held), and a
verdict is the vendor's. A match is therefore a lead for a person: it raises no alert and changes no score.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.connectors import opdocs
from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

FORMAT = "acip-file-classifications-1"
PARSER_VERSION = "file-classifications-1.0"
MAX_ENTRIES = 50_000
VENDOR_CAP = 20
MATCH_CAP = 500
VERDICTS = ("malicious", "suspicious", "clean", "unknown")

CAUTION = ("A verdict is the vendor's, and a component hash is what the inventory states; no file is held or examined here. A match is a "
           "lead for a person, not a detection, and a hash with no verdict is not clean.")


def parse(content: str) -> tuple[str, str, datetime, list[dict[str, Any]]]:
    digest, doc, entries = opdocs.load(content, FORMAT, "classifications", MAX_ENTRIES)
    vendor, exported_at = opdocs.text(doc, "vendor", "The document", 100), opdocs.moment(doc, "exported_at", "The document")
    out: dict[str, dict[str, Any]] = {}
    for n, c in enumerate(entries, 1):
        where = f"Classification {n}"
        entry = {"sha256": opdocs.sha256(c, "sha256", where), "verdict": opdocs.choice(c, "verdict", where, VERDICTS),
                 "family": opdocs.text(c, "family", where, 100, required=False)}
        had = out.get(entry["sha256"])
        if had and had["verdict"] != entry["verdict"]:
            raise opdocs.DocumentError("invalid_entry", f"{where} gives another verdict for a digest listed earlier.")
        out[entry["sha256"]] = entry
    return digest, vendor or "", exported_at or datetime.now(UTC), list(out.values())


def store(conn: Connection, tenant_id: str, actor_id: str, content: str, request_id: str | None) -> dict[str, Any]:
    digest, vendor, exported_at, entries = parse(content)
    row = one(conn, """INSERT INTO file_classification_imports (tenant_id, vendor, exported_at, classification_count, file_sha256,
                                                                parser_version, imported_by)
                       VALUES (:t, :s, :e, :n, :d, :v, :by)
                       RETURNING id::text AS id, vendor, exported_at, classification_count, file_sha256, created_at""",
              t=tenant_id, s=vendor, e=exported_at, n=len(entries), d=digest, v=PARSER_VERSION, by=actor_id) or {}
    execute_many(conn, "INSERT INTO file_classifications (tenant_id, import_id, sha256, verdict, family) VALUES (:t, :i, :sha256, :verdict, :family)",
                 [{"t": tenant_id, "i": row["id"], **c} for c in entries])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="file_classifications.imported", object_type="file_classification_import",
          object_id=row["id"], correlation_id=request_id)
    return {**row, "parser_version": PARSER_VERSION, "kept": "digest, verdict, family", "effect": "stored only: no alert is raised"}


_NEWEST = """SELECT DISTINCT ON (vendor) id::text AS id, vendor, exported_at, classification_count, file_sha256
             FROM file_classification_imports ORDER BY vendor, exported_at DESC, created_at DESC, id LIMIT :n"""
_VERDICTS = "SELECT verdict, count(*) AS n FROM file_classifications WHERE import_id = CAST(:i AS uuid) GROUP BY verdict"
_MATCHES = """SELECT f.sha256, f.verdict, f.family, c.name AS component, c.component_version AS version, a.id::text AS asset_id,
                     a.external_id AS asset, a.name AS asset_name
              FROM file_classifications f
              JOIN software_components c ON c.hashes->>'SHA-256' = f.sha256 AND c.removed_at IS NULL
              JOIN assets a ON a.id = c.asset_id
              WHERE f.import_id = CAST(:i AS uuid) AND f.verdict IN ('malicious', 'suspicious')
              ORDER BY f.verdict, a.external_id, c.name LIMIT :n"""


def overview(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"parser_version": PARSER_VERSION, "format": FORMAT, "caution": CAUTION,
            "read_limits": {"vendors": VENDOR_CAP, "matches_per_vendor": MATCH_CAP}}
    newest = rows(conn, _NEWEST, n=VENDOR_CAP + 1)
    if len(newest) > VENDOR_CAP:
        return {**base, "complete": None, "vendors": [], "reason": f"Exports of more than {VENDOR_CAP} vendors; nothing is judged on a part."}
    vendors, complete = [], True
    for imp in newest:
        counts = {r["verdict"]: r["n"] for r in rows(conn, _VERDICTS, i=imp["id"])}
        found = rows(conn, _MATCHES, i=imp["id"], n=MATCH_CAP + 1)
        cut = len(found) > MATCH_CAP
        complete = complete and not cut
        vendors.append({"vendor": imp["vendor"], "export": {**imp, "age_days": (now - imp["exported_at"]).days},
                        "verdicts": {v: counts.get(v, 0) for v in VERDICTS}, "matches": found[:MATCH_CAP],
                        "matches_complete": None if cut else True,
                        "match_means": "the inventory states this SHA-256 for a component, and this vendor's export classifies that digest"})
    return {**base, "complete": True if complete else None, "vendors": vendors,
            "totals": {"vendors": len(vendors), "matches_shown": sum(len(v["matches"]) for v in vendors)}}
