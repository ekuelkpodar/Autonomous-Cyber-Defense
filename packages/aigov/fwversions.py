"""Versions of a framework's identifier list from operator-supplied files (directive of 2026-12-29, section 6).

Reads the publisher's ATLAS data file (YAML) from local disk: nothing is fetched. Only identifiers, names and the
publisher's own relations are kept (a technique's tactics, a sub-technique's parent, the techniques a mitigation
names); descriptions, "use" text and case studies are never read into the result. A file with a problem is stored
as ``quarantined`` with the problems named and cannot be put in use.

Which version is in use changes what the framework references *show*. It changes no rule, no decision, no alert and
no policy, and a link of a rule to an identifier the version in use lacks is flagged, never dropped or re-pointed.
"""
import hashlib
import json
import re
from typing import Any

import yaml
from sqlalchemy import Connection

from packages.core import storable
from packages.core.db import execute, jdump, one, rows, scalar

PARSER_VERSION = "framework-atlas-1.1"
MAX_BYTES = 20_000_000
MAX_RECORDS = 5_000
ATLAS = "mitre-atlas"
_ID = {"tactic": re.compile(r"^AML\.TA\d{4}$"), "technique": re.compile(r"^AML\.T\d{4}$"),
       "sub-technique": re.compile(r"^AML\.T\d{4}\.\d{3}$"), "mitigation": re.compile(r"^AML\.M\d{4}$")}
_FRAMEWORK = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")


class FrameworkFileError(ValueError):
    """The file cannot be read as this format at all; nothing is stored."""


def _name(v: Any) -> str | None:
    return v.strip() if isinstance(v, str) and 0 < len(v.strip()) <= 300 and "\n" not in v.strip() and not storable.problem(v) else None


def parse_atlas(raw: bytes) -> dict[str, Any]:
    """Pure. Returns the version, the allow-listed records in a fixed order, and the problems found."""
    if len(raw) > MAX_BYTES:
        raise FrameworkFileError("The file is larger than this reader accepts.")
    try:
        doc = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise FrameworkFileError(f"Not readable as YAML ({type(e).__name__}).") from None
    matrix = doc.get("matrices") if isinstance(doc, dict) else None
    if not (isinstance(matrix, list) and matrix and isinstance(matrix[0], dict)) or not isinstance(doc.get("version"), str | int | float):
        raise FrameworkFileError("Not an ATLAS data file: no version or no matrix.")
    version = str(doc["version"]).strip()[:64]
    if storable.problem(version) or not version:
        raise FrameworkFileError("Not an ATLAS data file: the version is not text that can be stored.")
    problems: list[str] = []
    records: dict[str, dict[str, Any]] = {}

    def add(kind: str, rid: Any, name: Any, parent: str | None, related: list[str]) -> None:
        if not isinstance(rid, str) or not _ID[kind].match(rid):
            problems.append(f"{kind} with an identifier this reader does not recognise: {str(rid)[:40]!r}")
            return
        if rid in records:
            problems.append(f"identifier appears twice: {rid}")
            return
        if _name(name) is None:
            problems.append(f"{rid} has no usable name")
            return
        records[rid] = {"id": rid, "kind": kind, "name": _name(name), "parent": parent, "related": sorted(set(related))}

    def ids(v: Any) -> list[str]:
        return [x for x in v if isinstance(x, str) and len(x) <= 100 and not storable.problem(x)] if isinstance(v, list) else []

    def listed(key: str) -> list[Any]:
        got = m.get(key) or []
        if not isinstance(got, list):
            problems.append(f"'{key}' is not a list")
            return []
        return got

    m = matrix[0]
    for t in listed("tactics"):
        if isinstance(t, dict):
            add("tactic", t.get("id"), t.get("name"), None, [])
    for t in listed("techniques"):
        if not isinstance(t, dict):
            continue
        parent = t.get("specializes", t.get("subtechnique-of"))
        if parent is not None:
            add("sub-technique", t.get("id"), t.get("name"), (ids([parent]) or [None])[0], [])
        else:
            add("technique", t.get("id"), t.get("name"), None, ids(t.get("tactics")))
    for t in listed("mitigations"):
        if isinstance(t, dict):
            of = t.get("techniques") if isinstance(t.get("techniques"), list) else []
            add("mitigation", t.get("id"), t.get("name"), None, ids([x.get("id") for x in of if isinstance(x, dict)]))
    if len(records) > MAX_RECORDS:
        raise FrameworkFileError("The file holds more records than this reader accepts.")
    for r in records.values():                                   # every relation must point at a record of the same file
        want = "technique" if r["kind"] == "sub-technique" else None
        if r["kind"] == "sub-technique" and (r["parent"] not in records or records[r["parent"]]["kind"] != want):
            problems.append(f"{r['id']} names a parent that is not a technique of this file: {str(r['parent'])[:40]!r}")
        allowed = {"technique": ("tactic",), "mitigation": ("technique", "sub-technique")}.get(r["kind"], ())
        for x in r["related"]:
            if x not in records or records[x]["kind"] not in allowed:
                problems.append(f"{r['id']} names {x[:40]!r}, which is not a record of the expected kind in this file")
    counts = {k: sum(1 for r in records.values() if r["kind"] == k) for k in _ID}
    if not counts["tactic"] or not counts["technique"]:
        problems.append("the file holds no tactic or no technique")
    ordered = [records[k] for k in sorted(records)]
    first = raw[:400].decode("utf-8", "replace").splitlines()
    note = storable.text(" ".join(x.lstrip("# ").strip() for x in first if x.startswith("#")))[:500] or None
    return {"version": version, "records": ordered, "counts": counts, "problems": sorted(set(problems))[:50], "publisher_note": note,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "records_sha256": hashlib.sha256(json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}


def store(conn: Connection, framework: str, raw: bytes, imported_by: str) -> dict[str, Any]:
    """Store one file as a version. The same file again is reported as already held. Never puts a version in use."""
    if not _FRAMEWORK.match(framework):
        raise FrameworkFileError("Not a framework name this store accepts.")
    parsed = parse_atlas(raw)
    held = one(conn, "SELECT id, state FROM framework_versions WHERE framework = :f AND source_sha256 = :h", f=framework, h=parsed["source_sha256"])
    if held:
        return {**_version(conn, str(held["id"])), "status": "already_held"}
    state = "quarantined" if parsed["problems"] else "available"
    vid = str(scalar(conn, """INSERT INTO framework_versions (framework, version, source_sha256, records_sha256, parser_version, state, problems,
                                record_count, counts, publisher_note, imported_by)
                              VALUES (:f, :v, :s, :r, :p, :st, CAST(:pr AS jsonb), :n, CAST(:c AS jsonb), :note, :by) RETURNING id""",
                     f=framework, v=parsed["version"], s=parsed["source_sha256"], r=parsed["records_sha256"], p=PARSER_VERSION, st=state,
                     pr=jdump(parsed["problems"]), n=len(parsed["records"]), c=jdump(parsed["counts"]), note=parsed["publisher_note"],
                     by=imported_by[:120]))
    if parsed["records"]:
        execute(conn, """INSERT INTO framework_version_records (version_id, record_id, kind, name, parent, related)
                         SELECT CAST(:v AS uuid), x.id, x.kind, x.name, x.parent, x.related
                         FROM jsonb_to_recordset(CAST(:rows AS jsonb)) AS x(id text, kind text, name text, parent text, related jsonb)""",
                v=vid, rows=jdump(parsed["records"]))
    return {**_version(conn, vid), "status": "stored"}


_COLS = ("id, framework, version, source_sha256, records_sha256, parser_version, state, problems, record_count, counts, publisher_note, "
         "imported_by, imported_at")


def _version(conn: Connection, vid: str) -> dict[str, Any]:
    return one(conn, f"SELECT {_COLS} FROM framework_versions WHERE id = CAST(:v AS uuid)", v=vid)   # noqa: S608 - constant columns


def in_use(conn: Connection, framework: str) -> dict[str, Any] | None:
    """The version the newest activation names, or None when none was ever put in use (the bundled list then applies)."""
    return one(conn, f"""SELECT {', '.join('v.' + c for c in _COLS.split(', '))}, a.activated_at, a.activated_by, a.reason AS activation_reason
                         FROM framework_activations a JOIN framework_versions v ON v.id = a.version_id
                         WHERE a.framework = :f ORDER BY a.seq DESC LIMIT 1""", f=framework)   # noqa: S608 - constant columns


def activate(conn: Connection, framework: str, version_id: str, by: str, reason: str) -> dict[str, Any]:
    """Put a stored version in use. An earlier version can be chosen again: that is how a version is rolled back."""
    v = one(conn, "SELECT id, state, framework FROM framework_versions WHERE id = CAST(:v AS uuid)", v=version_id)
    if not v or v["framework"] != framework:
        raise LookupError("No such version of this framework.")
    if v["state"] != "available":
        raise FrameworkFileError("A quarantined version cannot be put in use.")
    execute(conn, "INSERT INTO framework_activations (framework, version_id, reason, activated_by) VALUES (:f, CAST(:v AS uuid), :r, :by)",
            f=framework, v=version_id, r=reason, by=by[:120])
    return in_use(conn, framework)


def catalog_input(conn: Connection) -> dict[str, Any] | None:
    """What ``frameworks.catalog`` takes as ``atlas``: the ATLAS version in use with its records, or None for the bundled list."""
    v = in_use(conn, ATLAS)
    return {"version": v, "records": records(conn, str(v["id"]))} if v else None


def records(conn: Connection, version_id: str) -> list[dict[str, Any]]:
    return rows(conn, """SELECT record_id AS id, kind, name, parent, related FROM framework_version_records
                         WHERE version_id = CAST(:v AS uuid) ORDER BY record_id LIMIT 5000""", v=version_id)


def versions(conn: Connection, framework: str) -> dict[str, Any]:
    used = in_use(conn, framework)
    items = rows(conn, f"SELECT {_COLS} FROM framework_versions WHERE framework = :f ORDER BY imported_at DESC, id LIMIT 200",   # noqa: S608
                 f=framework)
    history = rows(conn, """SELECT a.seq, a.version_id, v.version, a.reason, a.activated_by, a.activated_at
                            FROM framework_activations a JOIN framework_versions v ON v.id = a.version_id
                            WHERE a.framework = :f ORDER BY a.seq DESC LIMIT 200""", f=framework)
    return {"framework": framework, "in_use": used, "items": [{**i, "in_use": bool(used) and i["id"] == used["id"]} for i in items],
            "activations": history,
            "note": "Versions come from files an operator supplied; nothing is fetched. A version in use changes what the references show and "
                    "nothing else: no rule, decision, alert or policy reads it. With no version put in use, the bundled list applies."}


def diff(base: list[dict[str, Any]], other: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure comparison of two record lists by identifier."""
    a, b = {r["id"]: r for r in base}, {r["id"]: r for r in other}
    both = sorted(set(a) & set(b))
    return {"added": [{"id": k, "kind": b[k]["kind"], "name": b[k]["name"]} for k in sorted(set(b) - set(a))],
            "removed": [{"id": k, "kind": a[k]["kind"], "name": a[k]["name"]} for k in sorted(set(a) - set(b))],
            "renamed": [{"id": k, "from": a[k]["name"], "to": b[k]["name"]} for k in both if a[k]["name"] != b[k]["name"]],
            "relations_changed": [{"id": k, "from": {"parent": a[k]["parent"], "related": list(a[k]["related"])},
                                   "to": {"parent": b[k]["parent"], "related": list(b[k]["related"])}}
                                  for k in both if (a[k]["parent"], list(a[k]["related"])) != (b[k]["parent"], list(b[k]["related"]))],
            "unchanged": sum(1 for k in both if a[k] == b[k])}


def compare(conn: Connection, framework: str, base_id: str, other_id: str, linked: dict[str, list[str]]) -> dict[str, Any]:
    """``linked``: identifier to the rules whose proposed link names it. A link the other version would leave without
    its identifier is listed; nothing is changed."""
    pair = [one(conn, f"SELECT {_COLS} FROM framework_versions WHERE id = CAST(:v AS uuid) AND framework = :f", v=x, f=framework)   # noqa: S608
            for x in (base_id, other_id)]
    if not all(pair):
        raise LookupError("No such version of this framework.")
    d = diff(records(conn, base_id), records(conn, other_id))
    gone = {x["id"] for x in d["removed"]}
    return {"framework": framework, "base": pair[0], "other": pair[1], **d,
            "links_affected": [{"item": i, "rules": r, "effect": "removed in the other version"} for i, r in sorted(linked.items()) if i in gone]
                              + [{"item": x["id"], "rules": linked[x["id"]], "effect": "renamed in the other version"}
                                 for x in d["renamed"] if x["id"] in linked],
            "note": "A comparison of two stored identifier lists. It changes nothing and puts neither version in use."}
