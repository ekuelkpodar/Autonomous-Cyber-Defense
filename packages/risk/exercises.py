"""Outcomes of approved exercises (capability 087) set against the tenant's controls (capability 090).

An operator uploads the outcome list of an exercise that people ran elsewhere with approval. This platform runs no
exercise, emulates nothing and holds no offensive capability. Kept per outcome: its reference, the technique
identifier the exercise names, the result, and the control reference the exercise names. No procedure, command,
tool name, target detail or narrative is read.

Format ``acip-exercise-outcomes-1``:
``{"format", "name", "held_on", "approval_reference", "outcomes": [{"id", "technique", "result", "control_ref"}]}``

A technique identifier is kept as stated and marked by whether the bundled ATT&CK subset holds it (not checked when
no list is loaded); none is invented or corrected. A control reference is linked only when exactly one of the
tenant's controls carries it. The control view lists, for the newest exercise, the controls it names with an outcome
that was not detected: a gap as that exercise
reports it, which says nothing about the control's evidence status and is not coverage.
"""
from datetime import date
from typing import Any

from sqlalchemy.engine import Connection

from packages.connectors import opdocs
from packages.core.audit import audit
from packages.core.db import execute_many, one, rows

FORMAT = "acip-exercise-outcomes-1"
PARSER_VERSION = "exercise-outcomes-1.0"
MAX_OUTCOMES = 2_000
RESULTS = ("not_detected", "detected", "blocked", "not_tested")
EXERCISES_SHOWN = 20

CAUTION = ("Outcomes as the exercise's own report states them. The platform ran nothing. A technique identifier is the exercise's claim, a "
           "result holds for that exercise on that day, and a control named here is not thereby covered or uncovered.")


def parse(content: str) -> tuple[str, dict[str, Any], list[dict[str, Any]]]:
    digest, doc, entries = opdocs.load(content, FORMAT, "outcomes", MAX_OUTCOMES)
    ref = doc.get("approval_reference")
    if not isinstance(ref, str) or not ref.strip():
        raise opdocs.DocumentError("approval_missing", "Outcomes are taken only with the exercise's approval_reference.")
    held = doc.get("held_on")
    try:
        held_on = date.fromisoformat(held) if isinstance(held, str) and len(held) == 10 else None
    except ValueError:
        held_on = None
    if held_on is None or not 2000 <= held_on.year <= 2100:
        raise opdocs.DocumentError("invalid_entry", "The document: 'held_on' must be a date (YYYY-MM-DD).")
    head = {"name": opdocs.text(doc, "name", "The document", 200), "held_on": held_on,
            "approval_reference": opdocs.text(doc, "approval_reference", "The document", 200)}
    out, seen = [], set()
    for n, o in enumerate(entries, 1):
        where = f"Outcome {n}"
        oid = opdocs.text(o, "id", where, 200)
        if oid in seen:
            raise opdocs.DocumentError("invalid_entry", f"{where} repeats the id of an earlier outcome.")
        seen.add(oid)
        out.append({"outcome_ref": oid, "technique_id": opdocs.text(o, "technique", where, 20, required=False),
                    "result": opdocs.choice(o, "result", where, RESULTS),
                    "control_ref_stated": opdocs.text(o, "control_ref", where, 100, required=False)})
    return digest, head, out


def technique_list_loaded(conn: Connection) -> bool:
    return one(conn, "SELECT 1 AS x FROM techniques LIMIT 1") is not None


def store(conn: Connection, tenant_id: str, actor_id: str, content: str, request_id: str | None) -> dict[str, Any]:
    digest, head, outcomes = parse(content)
    stated = sorted({o["technique_id"] for o in outcomes if o["technique_id"]})
    known = {r["external_id"] for r in rows(conn, "SELECT external_id FROM techniques WHERE external_id = ANY(:i)", i=stated)} if stated else set()
    # With no technique list loaded, nothing can be said about an identifier: it is "not checked", never "not in the list".
    loaded = technique_list_loaded(conn)
    refs = sorted({o["control_ref_stated"] for o in outcomes if o["control_ref_stated"]})
    by_ref: dict[str, list[str]] = {}
    # Looked up on the tenant's connection: a reference links only to this tenant's control, and only when it names exactly one.
    for c in rows(conn, "SELECT id::text AS id, control_ref FROM controls WHERE control_ref = ANY(:r) ORDER BY id", r=refs) if refs else []:
        by_ref.setdefault(c["control_ref"], []).append(c["id"])
    for o in outcomes:
        o["technique_in_bundled_list"] = None if o["technique_id"] is None or not loaded else o["technique_id"] in known
        ids = by_ref.get(o["control_ref_stated"] or "", [])
        o["control_id"] = ids[0] if len(ids) == 1 else None
    row = one(conn, """INSERT INTO exercise_imports (tenant_id, name, held_on, approval_reference, outcome_count, file_sha256, parser_version,
                                                     imported_by)
                       VALUES (:t, :name, :held_on, :approval_reference, :n, :d, :v, :by)
                       RETURNING id::text AS id, name, held_on, outcome_count, file_sha256, created_at""",
              t=tenant_id, n=len(outcomes), d=digest, v=PARSER_VERSION, by=actor_id, **head) or {}
    execute_many(conn, """INSERT INTO exercise_outcomes (tenant_id, import_id, outcome_ref, technique_id, technique_in_bundled_list, result,
                                                         control_ref_stated, control_id)
                          VALUES (:t, :i, :outcome_ref, :technique_id, :technique_in_bundled_list, :result, :control_ref_stated,
                                  CAST(:control_id AS uuid))""", [{"t": tenant_id, "i": row["id"], **o} for o in outcomes])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="exercise.outcomes.imported", object_type="exercise_import", object_id=row["id"],
          correlation_id=request_id)
    return {**row, "parser_version": PARSER_VERSION, "kept": "outcome reference, technique identifier, result, control reference",
            "technique_list": "bundled subset loaded" if loaded else "not loaded: identifiers were not checked",
            "techniques_not_in_bundled_list": sorted(set(stated) - known) if loaded else None,
            "control_refs_not_linked": sorted(r for r in refs if len(by_ref.get(r, [])) != 1),
            "approval": "as stated by the importer; not checked here"}


_IMPORTS = """SELECT id::text AS id, name, held_on, approval_reference, outcome_count, file_sha256, created_at FROM exercise_imports
              ORDER BY held_on DESC, created_at DESC, id LIMIT :n"""
_RESULTS = "SELECT result, count(*) AS n FROM exercise_outcomes WHERE import_id = CAST(:i AS uuid) GROUP BY result"
_OUTCOMES = """SELECT o.outcome_ref, o.technique_id, o.technique_in_bundled_list, t.name AS technique_name, o.result, o.control_ref_stated,
                      o.control_id::text AS control_id, c.title AS control_title, c.framework
               FROM exercise_outcomes o LEFT JOIN techniques t ON t.external_id = o.technique_id AND o.technique_in_bundled_list
               LEFT JOIN controls c ON c.id = o.control_id
               WHERE o.import_id = CAST(:i AS uuid) ORDER BY o.outcome_ref LIMIT :n"""


def overview(conn: Connection) -> dict[str, Any]:
    """The exercises on record, newest first, each with its results as reported (087)."""
    base = {"parser_version": PARSER_VERSION, "format": FORMAT, "caution": CAUTION, "read_limits": {"exercises_shown": EXERCISES_SHOWN}}
    found = rows(conn, _IMPORTS, n=EXERCISES_SHOWN + 1)
    items = []
    for e in found[:EXERCISES_SHOWN]:
        counts = {r["result"]: r["n"] for r in rows(conn, _RESULTS, i=e["id"])}
        items.append({**e, "results": {r: counts.get(r, 0) for r in RESULTS}})
    return {**base, "exercises": items, "more_exercises_than_shown": len(found) > EXERCISES_SHOWN}


def control_view(conn: Connection) -> dict[str, Any]:
    """The newest exercise set against the tenant's controls (090). Derived on each read."""
    base = {"parser_version": PARSER_VERSION, "caution": CAUTION,
            "wording": "A gap here is an outcome the newest exercise reports as not detected for a control it names. It is not the control's "
                       "evidence status, and a control the exercise does not name is not judged."}
    newest = rows(conn, _IMPORTS, n=1)
    if not newest:
        return {**base, "exercise": None, "controls": [], "state": "no_exercise_imported"}
    outcomes = rows(conn, _OUTCOMES, i=newest[0]["id"], n=MAX_OUTCOMES)
    controls: dict[str, dict[str, Any]] = {}
    for o in outcomes:
        if o["control_id"] is None:
            continue
        named = {"id": o["control_id"], "control_ref": o["control_ref_stated"], "title": o["control_title"], "framework": o["framework"]}
        c = controls.setdefault(o["control_id"], {"control": named, "results": dict.fromkeys(RESULTS, 0), "outcomes": []})
        c["results"][o["result"]] += 1
        c["outcomes"].append({k: o[k] for k in ("outcome_ref", "technique_id", "technique_in_bundled_list", "technique_name", "result")})
    out = []
    for c in controls.values():
        r = c["results"]
        c["state"] = ("gap_reported" if r["not_detected"] else "detected_or_blocked_in_this_exercise" if r["detected"] + r["blocked"]
                      else "named_but_not_tested")
        out.append(c)
    order = ("gap_reported", "named_but_not_tested", "detected_or_blocked_in_this_exercise")
    out.sort(key=lambda c: (order.index(c["state"]), c["control"]["control_ref"] or ""))
    unlinked = [o for o in outcomes if o["control_id"] is None]
    return {**base, "state": "exercise_shown", "exercise": {k: newest[0][k] for k in ("id", "name", "held_on", "outcome_count")}, "controls": out,
            "totals": {"controls_named": len(out), **{s: sum(1 for c in out if c["state"] == s) for s in order},
                       "outcomes_naming_no_control": sum(1 for o in unlinked if not o["control_ref_stated"]),
                       "outcomes_whose_control_reference_was_not_linked": sum(1 for o in unlinked if o["control_ref_stated"])},
            "techniques_resemble": "a technique identifier is the exercise's own claim about what an outcome resembles"}
