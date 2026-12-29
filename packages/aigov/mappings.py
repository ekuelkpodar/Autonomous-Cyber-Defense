"""A tenant's own mappings from an AI risk category to a framework record, with who said so and who agreed.

The platform ships no such mapping: writing one from two titles would be inventing it. Here a person of the tenant
states that a category relates to a record of a listed framework, and another person accepts or rejects that. It is
those two people's opinion, kept with the versions it was stated for. It is not evidence, not conformance and not
coverage, and nothing in detection, decisions or scoring reads it.

Append-only: the present state of a mapping is its newest row. A mapping whose record the list in use no longer holds
is flagged, never dropped or re-pointed."""
from typing import Any

from sqlalchemy import Connection

from packages.aigov import domains, frameworks
from packages.core.audit import audit
from packages.core.db import execute, one, rows, scalar

LIMIT = 2000          # mappings read for one tenant; more than this is reported, not cut silently
OPEN = ("proposed", "accepted")


class MappingError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


def _lists(atlas: dict[str, Any] | None) -> tuple[dict[tuple[str, str], str], dict[str, str], str]:
    """Every record a mapping may name: the identifiers and titles of the frameworks listed here, in the version in use."""
    cat = frameworks.catalog(None, atlas)
    items = {(f["id"], i["id"]): i["title"] for f in cat["frameworks"] for i in f["items"]}
    versions = {f["id"]: str(f["version"]) for f in cat["frameworks"]}
    return items, versions, cat["version"]


def _category(category_id: str) -> None:
    if category_id not in {c["id"] for c in domains.registry()}:
        raise MappingError(404, "not_found", "No such category.")


def _latest(conn: Connection, category_id: str, framework: str, item: str) -> dict[str, Any] | None:
    return one(conn, """SELECT event, actor_id, seq FROM ai_category_mappings WHERE category_id = :c AND framework = :f AND item = :i
                        ORDER BY seq DESC LIMIT 1""", c=category_id, f=framework, i=item)


def _proposer(conn: Connection, category_id: str, framework: str, item: str) -> str | None:
    return scalar(conn, """SELECT actor_id FROM ai_category_mappings WHERE category_id = :c AND framework = :f AND item = :i AND event = 'proposed'
                           ORDER BY seq DESC LIMIT 1""", c=category_id, f=framework, i=item)


def _write(conn: Connection, tenant_id: str, actor_id: str, category_id: str, framework: str, item: str, title: str, event: str,
           reason: str, versions: dict[str, str], catalog_version: str) -> None:
    execute(conn, """INSERT INTO ai_category_mappings (tenant_id, category_id, framework, item, item_title, event, reason, registry_version,
                       catalog_version, list_version, actor_id)
                     VALUES (:t, :c, :f, :i, :title, :e, :why, :rv, :cv, :lv, CAST(:u AS uuid))""",
            t=tenant_id, c=category_id, f=framework, i=item, title=title, e=event, why=reason, rv=domains.REGISTRY_VERSION, cv=catalog_version,
            lv=versions.get(framework, "unknown"), u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"ai.category_mapping.{event}", object_type="ai_category_mapping",
          object_id=f"{category_id}|{framework}|{item}", reason=f"registry {domains.REGISTRY_VERSION}, list {versions.get(framework, 'unknown')}")


def propose(conn: Connection, tenant_id: str, actor_id: str, category_id: str, framework: str, item: str, reason: str,
            atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    _category(category_id)
    items, versions, cv = _lists(atlas)
    if (framework, item) not in items:
        raise MappingError(404, "not_found", "No such record in the frameworks listed here, in the version in use. "
                           "Only listed identifiers can be named; none is invented.")
    last = _latest(conn, category_id, framework, item)
    if last and last["event"] in OPEN:
        raise MappingError(409, "already_stated", f"This mapping is already {last['event']}. Withdraw it first to state it again.")
    _write(conn, tenant_id, actor_id, category_id, framework, item, items[(framework, item)], "proposed", reason, versions, cv)
    return _one(conn, category_id, framework, item, atlas)


def review(conn: Connection, tenant_id: str, actor_id: str, category_id: str, framework: str, item: str, decision: str, reason: str,
           atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    last = _latest(conn, category_id, framework, item)
    if last is None:
        raise MappingError(404, "not_found", "No such mapping.")
    if last["event"] != "proposed":
        raise MappingError(409, "not_waiting", f"This mapping is {last['event']}; only a proposed mapping can be reviewed.")
    if str(last["actor_id"]) == str(actor_id):
        raise MappingError(409, "same_person", "The person who proposed a mapping cannot review it.")
    items, versions, cv = _lists(atlas)
    title = items.get((framework, item)) or scalar(conn, """SELECT item_title FROM ai_category_mappings WHERE category_id = :c AND framework = :f
                                                            AND item = :i ORDER BY seq DESC LIMIT 1""", c=category_id, f=framework, i=item)
    if decision == "accepted" and (framework, item) not in items:
        raise MappingError(409, "not_in_version_in_use", "The list in use no longer holds this record; the mapping can be rejected or withdrawn.")
    _write(conn, tenant_id, actor_id, category_id, framework, item, title, decision, reason, versions, cv)
    return _one(conn, category_id, framework, item, atlas)


def withdraw(conn: Connection, tenant_id: str, actor_id: str, category_id: str, framework: str, item: str, reason: str,
             atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    last = _latest(conn, category_id, framework, item)
    if last is None:
        raise MappingError(404, "not_found", "No such mapping.")
    if last["event"] not in OPEN:
        raise MappingError(409, "not_standing", f"This mapping is already {last['event']}.")
    _, versions, cv = _lists(atlas)
    title = scalar(conn, """SELECT item_title FROM ai_category_mappings WHERE category_id = :c AND framework = :f AND item = :i
                            ORDER BY seq DESC LIMIT 1""", c=category_id, f=framework, i=item)
    _write(conn, tenant_id, actor_id, category_id, framework, item, title, "withdrawn", reason, versions, cv)
    return _one(conn, category_id, framework, item, atlas)


_READ = """SELECT DISTINCT ON (m.category_id, m.framework, m.item) m.category_id, m.framework, m.item, m.item_title, m.event AS status,
             m.reason, m.registry_version, m.catalog_version, m.list_version, m.at, u.email AS by,
             (SELECT p.actor_id FROM ai_category_mappings p WHERE p.category_id = m.category_id AND p.framework = m.framework AND p.item = m.item
                AND p.event = 'proposed' ORDER BY p.seq DESC LIMIT 1) AS proposed_by_id,
             (SELECT count(*) FROM ai_category_mappings h WHERE h.category_id = m.category_id AND h.framework = m.framework
                AND h.item = m.item) AS entries
           FROM ai_category_mappings m LEFT JOIN users u ON u.id = m.actor_id {where}
           ORDER BY m.category_id, m.framework, m.item, m.seq DESC LIMIT :n"""


def _shape(r: dict[str, Any], items: dict[tuple[str, str], str], versions: dict[str, str], names: dict[str, str]) -> dict[str, Any]:
    listed = (r["framework"], r["item"]) in items
    flags = []
    if not listed:
        flags.append("not_in_version_in_use")
    if r["registry_version"] != domains.REGISTRY_VERSION:
        flags.append("stated_for_an_earlier_category_list")
    if r["list_version"] != versions.get(r["framework"]):
        flags.append("stated_for_another_framework_version")
    return {**{k: r[k] for k in ("category_id", "framework", "item", "item_title", "status", "reason", "at", "by", "entries")},
            "category": names.get(r["category_id"]), "proposed_by_id": str(r["proposed_by_id"]) if r["proposed_by_id"] else None,
            "stated_for": {"registry": r["registry_version"], "catalog": r["catalog_version"], "framework_version": r["list_version"]},
            "in_version_in_use": listed, "flags": flags}


def listing(conn: Connection, atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    items, versions, _ = _lists(atlas)
    names = {c["id"]: c["name"] for c in domains.registry()}
    got = rows(conn, _READ.format(where=""), n=LIMIT + 1)
    out = [_shape(r, items, versions, names) for r in got[:LIMIT]]
    return {"items": out, "shown": len(out), "complete": len(got) <= LIMIT,
            "counts": {s: sum(1 for m in out if m["status"] == s) for s in ("proposed", "accepted", "rejected", "withdrawn")},
            "frameworks": [{"id": f, "version": v, "records": sum(1 for k in items if k[0] == f)} for f, v in sorted(versions.items())
                           if any(k[0] == f for k in items)],
            "note": "Each mapping is this tenant's own statement: one person proposed it and, where accepted, another agreed. The platform "
                    "ships no mapping between a category and a framework record. A mapping is not evidence, conformance or coverage, and "
                    "no rule, decision or score reads it. ATT&CK and D3FEND records cannot be named here: they are loaded elsewhere."}


def _one(conn: Connection, category_id: str, framework: str, item: str, atlas: dict[str, Any] | None) -> dict[str, Any]:
    items, versions, _ = _lists(atlas)
    names = {c["id"]: c["name"] for c in domains.registry()}
    r = rows(conn, _READ.format(where="WHERE m.category_id = :c AND m.framework = :f AND m.item = :i"), c=category_id, f=framework, i=item, n=1)
    return _shape(r[0], items, versions, names)


# ---- a tenant's own statement about a category: owner, what remains, or that it does not apply ----
STATEMENT_NOTE = ("One person's statement for this tenant, with their reason. It is not an assessment by the platform, changes none of the "
                  "derived states, and is read by no rule, decision or score. 'Not applicable' needs its justification and hides nothing.")


def state_category(conn: Connection, tenant_id: str, actor_id: str, category_id: str, owner: str | None, residual_risk: str,
                   not_applicable: bool, reason: str) -> dict[str, Any]:
    _category(category_id)
    if not_applicable and residual_risk != "not_assessed":
        raise MappingError(422, "not_applicable_has_no_rating", "A category stated as not applicable carries no residual-risk rating.")
    execute(conn, """INSERT INTO ai_category_statements (tenant_id, category_id, owner, residual_risk, not_applicable, reason,
                                                         registry_version, actor_id)
                     VALUES (:t, :c, :o, :r, :na, :why, :rv, CAST(:u AS uuid))""",
            t=tenant_id, c=category_id, o=owner, r=residual_risk, na=not_applicable, why=reason, rv=domains.REGISTRY_VERSION, u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.category_statement.recorded", object_type="ai_category_statement",
          object_id=category_id, reason=f"registry {domains.REGISTRY_VERSION}")
    return statements(conn)["items"][category_id]


def statements(conn: Connection) -> dict[str, Any]:
    """The newest statement of each category (there are 80 categories, so at most 80 rows)."""
    got = rows(conn, """SELECT DISTINCT ON (s.category_id) s.category_id, s.owner, s.residual_risk, s.not_applicable, s.reason, s.registry_version,
                               s.at, u.email AS by,
                               (SELECT count(*) FROM ai_category_statements h WHERE h.category_id = s.category_id) AS entries
                        FROM ai_category_statements s LEFT JOIN users u ON u.id = s.actor_id
                        ORDER BY s.category_id, s.seq DESC LIMIT 200""")
    return {"items": {r["category_id"]: {**r, "stated_for_an_earlier_category_list": r["registry_version"] != domains.REGISTRY_VERSION} for r in got},
            "note": STATEMENT_NOTE}
