"""Stored static-analysis imports and what the newest one reports (capability 031).

An import is the operator's SARIF file for one repository, as that file states it: the platform runs no analyser, reads
no repository and holds no source code. What is "current" for a repository and tool is the newest import; the comparison
with the import before it is derived on read. A result is identified by rule, file and line, so a line that moved shows
as one result gone and one new: that limit is stated in every answer.
"""
from typing import Any

from sqlalchemy.engine import Connection

from packages.connectors import sarif
from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

CODESCAN_VERSION = "code-scan-1.0"
PAIR_CAP = 500               # repository and tool pairs shown
FINDING_CAP = 5_000          # results of one import shown or compared
_RANK = {"error": 3, "warning": 2, "note": 1, "none": 0}

CAUTION = ("Results are what the imported file reports. The platform ran no analysis and holds no source code; a result is the tool's "
           "claim, not a confirmed defect, and a file that reports nothing does not show the code is free of defects. A result is "
           "matched to the previous import by rule, file and line, so a line that moved appears as one gone and one new.")

_LATEST = """SELECT DISTINCT ON (repository, tool) id::text AS id, repository, tool, tool_version, commit_ref, created_at, classification,
                    results_total, stored, skipped, rejected, file_sha256
             FROM code_scan_imports ORDER BY repository, tool, created_at DESC LIMIT :n"""
_PREVIOUS = """SELECT id::text AS id, created_at, commit_ref FROM code_scan_imports
               WHERE repository = :r AND tool = :t AND created_at < :at ORDER BY created_at DESC LIMIT 1"""
_FINDINGS = """SELECT rule_id, level, path, line, suppressed FROM code_findings WHERE import_id = CAST(:i AS uuid)
               ORDER BY rule_id, path, line LIMIT :n"""


def store(conn: Connection, tenant_id: str, actor_id: str, repository: str, commit_ref: str | None, classification: str,
          content: str, request_id: str | None) -> tuple[dict[str, Any], bool]:
    digest, runs = sarif.parse(content)
    out, created = [], False
    for run in runs:
        had = one(conn, """SELECT id::text AS id, created_at FROM code_scan_imports
                           WHERE repository = :r AND tool = :t AND file_sha256 = :h""", r=repository, t=run.tool, h=digest)
        summary = {"tool": run.tool, "tool_version": run.tool_version, "results_total": run.results_total, "stored": len(run.findings),
                   "skipped": dict(sorted(run.skipped.items())), "rejected": len(run.rejected),
                   "rejected_shown": run.rejected[:sarif.REASONS_SHOWN]}
        if had:
            out.append({**summary, "import_id": had["id"], "already_imported_at": had["created_at"]})
            continue
        row = one(conn, """INSERT INTO code_scan_imports (tenant_id, repository, commit_ref, tool, tool_version, file_sha256, classification,
                                                          parser_version, results_total, stored, skipped, rejected, imported_by)
                           VALUES (:t, :r, :c, :tool, :tv, :h, :cl, :pv, :n, :s, :sk, :rej, :a) RETURNING id::text AS id""",
                  t=tenant_id, r=repository, c=commit_ref, tool=run.tool, tv=run.tool_version, h=digest, cl=classification,
                  pv=sarif.PARSER_VERSION, n=run.results_total, s=len(run.findings), sk=sum(run.skipped.values()), rej=len(run.rejected),
                  a=actor_id) or {}
        if run.findings:
            execute_many(conn, """INSERT INTO code_findings (tenant_id, import_id, rule_id, level, path, line, suppressed)
                                  VALUES (:t, :i, :rule_id, :level, :path, :line, :suppressed)""",
                         [{"t": tenant_id, "i": row["id"], **f} for f in run.findings])
        audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="code_scan.imported", object_type="code_scan_import",
              object_id=row["id"], correlation_id=request_id)
        created = True
        out.append({**summary, "import_id": row["id"], "already_imported_at": None})
    return {"parser_version": sarif.PARSER_VERSION, "file_sha256": digest, "repository": repository, "runs": out, "caution": CAUTION}, created


def _keys(found: list[dict[str, Any]]) -> set[tuple[Any, ...]]:
    return {(f["rule_id"], f["path"], f["line"]) for f in found if not f["suppressed"]}


def overview(conn: Connection) -> dict[str, Any]:
    base = {"code_scan_version": CODESCAN_VERSION, "caution": CAUTION,
            "read_limits": {"repository_tool_pairs": PAIR_CAP, "results_per_import": FINDING_CAP}}
    latest = rows(conn, _LATEST, n=PAIR_CAP + 1)
    if len(latest) > PAIR_CAP:
        return {**base, "complete": None, "items": [],
                "reason": f"More than {PAIR_CAP} repository and tool pairs; none is summarised from a part of them."}
    items = []
    for imp in latest:
        found = rows(conn, _FINDINGS, i=imp["id"], n=FINDING_CAP + 1)
        item: dict[str, Any] = {"repository": imp["repository"], "tool": imp["tool"], "tool_version": imp["tool_version"],
                                "latest_import": {"id": imp["id"], "imported_at": imp["created_at"], "commit_ref": imp["commit_ref"],
                                                  "classification": imp["classification"], "file_sha256": imp["file_sha256"],
                                                  "results_total": imp["results_total"], "stored": imp["stored"], "skipped": imp["skipped"],
                                                  "rejected": imp["rejected"]}}
        if len(found) > FINDING_CAP:
            items.append({**item, "complete": None, "reason": f"The import holds more than {FINDING_CAP} results; they are not counted in part."})
            continue
        active = [f for f in found if not f["suppressed"]]
        by_level = {level: sum(1 for f in active if f["level"] == level) for level in sarif.LEVELS}
        prev = one(conn, _PREVIOUS, r=imp["repository"], t=imp["tool"], at=imp["created_at"])
        compared: dict[str, Any] | None = None
        if prev:
            before = rows(conn, _FINDINGS, i=prev["id"], n=FINDING_CAP + 1)
            if len(before) > FINDING_CAP:
                compared = {"previous_import": prev["id"], "complete": None}
            else:
                now, then = _keys(found), _keys(before)
                compared = {"previous_import": prev["id"], "previous_imported_at": prev["created_at"], "complete": True,
                            "new": len(now - then), "no_longer_reported": len(then - now), "in_both": len(now & then)}
        shown = sorted(active, key=lambda f: (-_RANK[f["level"]], f["rule_id"], f["path"], f["line"] or 0))[:50]
        items.append({**item, "complete": True, "reported": len(active), "by_level": by_level,
                      "suppressed_in_file": len(found) - len(active), "compared_with_previous": compared, "results_shown": shown,
                      "more_results_than_shown": len(active) > len(shown)})
    return {**base, "complete": True, "items": items}
