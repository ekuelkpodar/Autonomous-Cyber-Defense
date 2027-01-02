"""Authorized lab assessment reports (capabilities 032 and 086).

An operator uploads the result list of an assessment that was run elsewhere, by people authorized to run it, against a
lab, test or staging target. This platform runs no assessment and probes nothing. Only allow-listed fields of a finding
are kept: its reference, category, severity and location (a path; a location with a query string is refused). No
request, response, payload, proof, reproduction step or credential is read.

Format ``acip-lab-assessment-1``:
``{"format", "kind", "tool", "target_environment", "authorization_reference", "assessed_at",
"findings": [{"id", "category", "severity", "location"}]}``

A report is taken only when it names a lab, test or staging target and carries an authorization reference. The
reference is the importer's statement; it cannot be checked here. The view compares an asset's newest report with the
one before it. A finding that a later report no longer lists is "no longer reported", not fixed.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.connectors import opdocs
from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

FORMAT = "acip-lab-assessment-1"
PARSER_VERSION = "lab-assessment-1.0"
MAX_FINDINGS = 5_000
ASSET_CAP = 200
SHOWN = 50
KINDS = ("dast", "penetration_test", "other")
ENVIRONMENTS = ("lab", "test", "staging")
SEVERITIES = ("critical", "high", "medium", "low", "info")

CAUTION = ("Findings as a report states them, from an assessment run elsewhere against a lab, test or staging target. This platform probes "
           "nothing. The authorization reference is the importer's statement, and 'no longer reported' is not 'fixed'.")


def parse(content: str) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    digest, doc, entries = opdocs.load(content, FORMAT, "findings", MAX_FINDINGS)
    if doc.get("target_environment") not in ENVIRONMENTS:
        raise opdocs.DocumentError("not_a_lab_target", "Only reports about a lab, test or staging target are taken "
                                   f"(target_environment: {', '.join(ENVIRONMENTS)}).")
    head = {"kind": opdocs.choice(doc, "kind", "The document", KINDS), "tool": opdocs.text(doc, "tool", "The document", 100),
            "target_environment": doc["target_environment"], "assessed_at": opdocs.moment(doc, "assessed_at", "The document")}
    ref = doc.get("authorization_reference")
    if not isinstance(ref, str) or not ref.strip():
        raise opdocs.DocumentError("authorization_missing", "A report is taken only with an authorization_reference.")
    head["authorization_reference"] = opdocs.text(doc, "authorization_reference", "The document", 200)
    out, seen = [], set()
    for n, f in enumerate(entries, 1):
        where = f"Finding {n}"
        fid = opdocs.text(f, "id", where, 200)
        if fid in seen:
            raise opdocs.DocumentError("invalid_entry", f"{where} repeats the id of an earlier finding.")
        seen.add(fid)
        location = opdocs.text(f, "location", where, 300, required=False)
        if location and any(c in location for c in "?#"):
            raise opdocs.DocumentError("invalid_entry", f"{where}: a location is a path without a query string or fragment.")
        out.append({"finding_ref": fid, "category": opdocs.text(f, "category", where, 100),
                    "severity": opdocs.choice(f, "severity", where, SEVERITIES), "location": location})
    return digest, head, out


def store(conn: Connection, tenant_id: str, actor_id: str, asset_id: str, content: str, request_id: str | None) -> dict[str, Any]:
    digest, head, findings = parse(content)
    row = one(conn, """INSERT INTO lab_assessments (tenant_id, asset_id, kind, tool, target_environment, authorization_reference, assessed_at,
                                                    finding_count, file_sha256, parser_version, imported_by)
                       VALUES (:t, CAST(:a AS uuid), :kind, :tool, :target_environment, :authorization_reference, :assessed_at, :n, :d, :v, :by)
                       RETURNING id::text AS id, asset_id::text AS asset_id, kind, tool, target_environment, assessed_at, finding_count,
                                 file_sha256""",
              t=tenant_id, a=asset_id, n=len(findings), d=digest, v=PARSER_VERSION, by=actor_id, **head) or {}
    execute_many(conn, """INSERT INTO lab_assessment_findings (tenant_id, assessment_id, finding_ref, category, severity, location)
                          VALUES (:t, :i, :finding_ref, :category, :severity, :location)""",
                 [{"t": tenant_id, "i": row["id"], **f} for f in findings])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="lab_assessment.imported", object_type="lab_assessment", object_id=row["id"],
          correlation_id=request_id)
    return {**row, "parser_version": PARSER_VERSION, "kept": "finding reference, category, severity, location",
            "authorization": "as stated by the importer; not checked here"}


_ASSETS = """SELECT a.id::text AS id, a.external_id, a.name FROM assets a
             WHERE EXISTS (SELECT 1 FROM lab_assessments l WHERE l.asset_id = a.id) ORDER BY a.external_id LIMIT :n"""
_LAST_TWO = """SELECT id::text AS id, kind, tool, target_environment, authorization_reference, assessed_at, finding_count, file_sha256
               FROM lab_assessments WHERE asset_id = CAST(:a AS uuid) ORDER BY assessed_at DESC, created_at DESC, id LIMIT 2"""
_FINDINGS = """SELECT finding_ref, category, severity, location FROM lab_assessment_findings WHERE assessment_id = CAST(:i AS uuid)
               ORDER BY finding_ref LIMIT :n"""


def overview(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"parser_version": PARSER_VERSION, "format": FORMAT, "caution": CAUTION, "read_limits": {"assets": ASSET_CAP}}
    assets = rows(conn, _ASSETS, n=ASSET_CAP + 1)
    if len(assets) > ASSET_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {ASSET_CAP} assets with reports; nothing is judged on a part."}
    items = []
    for a in assets:
        two = rows(conn, _LAST_TWO, a=a["id"])
        new = rows(conn, _FINDINGS, i=two[0]["id"], n=MAX_FINDINGS)
        by_severity = {s: sum(1 for f in new if f["severity"] == s) for s in SEVERITIES}
        rank = {s: n for n, s in enumerate(SEVERITIES)}
        item: dict[str, Any] = {"asset": a, "newest_report": {**two[0], "age_days": (now - two[0]["assessed_at"]).days},
                                "findings_by_severity": by_severity, "against_the_report_before": None,
                                "findings": sorted(new, key=lambda f: (rank[f["severity"]], f["finding_ref"]))[:SHOWN],
                                "more_findings_than_shown": len(new) > SHOWN}
        if len(two) == 2:
            old = {f["finding_ref"] for f in rows(conn, _FINDINGS, i=two[1]["id"], n=MAX_FINDINGS)}
            cur = {f["finding_ref"] for f in new}
            item["against_the_report_before"] = {"report_before": {"id": two[1]["id"], "assessed_at": two[1]["assessed_at"], "tool": two[1]["tool"]},
                                                 "newly_reported": len(cur - old), "still_reported": len(cur & old),
                                                 "no_longer_reported": len(old - cur),
                                                 "same_tool_and_kind": (two[0]["tool"], two[0]["kind"]) == (two[1]["tool"], two[1]["kind"])}
        items.append(item)
    return {**base, "complete": True, "items": items,
            "totals": {"assets": len(items), **{s: sum(i["findings_by_severity"][s] for i in items) for s in SEVERITIES}}}
