"""Encryption posture against declared requirements (capability 048).

The tenant declares, per asset criticality, whether encryption at rest and in transit is required. A person states
an asset's posture (yes, no or unknown for each). The view compares the newest statement of each asset with the newest
requirement for its criticality; the result is derived on each read.

A posture is a person's statement: nothing is measured, no system, disk, certificate or key is examined, and no
algorithm, key length or key custody is modelled. "Meets" therefore means "the statement meets the declared requirement".
"""
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import one, rows

ENCRYPTION_VERSION = "encryption-posture-1.0"
ASSET_CAP = 5_000
SHOWN = 200

CAUTION = ("A posture is a person's statement and a requirement is the tenant's own declaration. Nothing is measured: no disk, certificate or "
           "key is examined. 'Meets' means the statement meets the declared requirement.")

_REQUIREMENTS = """SELECT DISTINCT ON (criticality) criticality, at_rest_required, in_transit_required, created_at AS set_at, set_by::text AS set_by
                   FROM encryption_requirements ORDER BY criticality, created_at DESC, id"""
_ASSETS = """SELECT a.id::text AS id, a.external_id, a.name, a.criticality, s.at_rest, s.in_transit, s.created_at AS stated_at,
                    s.stated_by::text AS stated_by
             FROM assets a LEFT JOIN LATERAL (SELECT at_rest, in_transit, created_at, stated_by FROM encryption_statements e
                                              WHERE e.asset_id = a.id ORDER BY e.created_at DESC, e.id LIMIT 1) s ON true
             ORDER BY a.external_id LIMIT :n"""
ORDER = ("gap", "posture_unknown", "not_stated", "no_criticality", "no_requirement_for_this_criticality", "meets_requirement")


def _judge(required: bool, stated: str | None) -> str:
    if not required:
        return "not_required"
    return {"yes": "met", "no": "gap", "unknown": "unknown", None: "not_stated"}[stated]


def overview(conn: Connection) -> dict[str, Any]:
    reqs = {r["criticality"]: r for r in rows(conn, _REQUIREMENTS)}
    base = {"encryption_version": ENCRYPTION_VERSION, "caution": CAUTION, "read_limits": {"assets": ASSET_CAP, "assets_shown": SHOWN},
            "requirements": [reqs[c] for c in sorted(reqs)], "criticalities_without_requirement": [c for c in range(1, 6) if c not in reqs]}
    assets = rows(conn, _ASSETS, n=ASSET_CAP + 1)
    if len(assets) > ASSET_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {ASSET_CAP} assets; nothing is judged on a part of them."}
    items = []
    for a in assets:
        req = reqs.get(a["criticality"])
        item: dict[str, Any] = {"asset": {"id": a["id"], "external_id": a["external_id"], "name": a["name"], "criticality": a["criticality"]},
                                "statement": None if a["stated_at"] is None else {"at_rest": a["at_rest"], "in_transit": a["in_transit"],
                                                                                 "stated_at": a["stated_at"], "stated_by": a["stated_by"]},
                                "at_rest": None, "in_transit": None}
        if a["criticality"] is None:
            item["state"] = "no_criticality"
        elif req is None:
            item["state"] = "no_requirement_for_this_criticality"
        else:
            parts = (_judge(req["at_rest_required"], a["at_rest"]), _judge(req["in_transit_required"], a["in_transit"]))
            item["at_rest"], item["in_transit"] = parts
            item["state"] = ("gap" if "gap" in parts else "posture_unknown" if "unknown" in parts else "not_stated" if "not_stated" in parts
                             else "meets_requirement")
        items.append(item)
    items.sort(key=lambda i: (ORDER.index(i["state"]), -(i["asset"]["criticality"] or 0), i["asset"]["external_id"]))
    return {**base, "complete": True, "items": items[:SHOWN], "more_assets_than_shown": len(items) > SHOWN,
            "totals": {"assets": len(items), **{s: sum(1 for i in items if i["state"] == s) for s in ORDER}}}


def set_requirement(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None) -> dict[str, Any]:
    row = one(conn, """INSERT INTO encryption_requirements (tenant_id, criticality, at_rest_required, in_transit_required, set_by)
                       VALUES (:t, :c, :r, :i, :by) RETURNING id::text AS id, criticality, at_rest_required, in_transit_required, created_at""",
              t=tenant_id, c=body.criticality, r=body.at_rest_required, i=body.in_transit_required, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="encryption.requirement.set", object_type="encryption_requirement",
          object_id=row["id"], correlation_id=request_id)
    return row


def state_posture(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None) -> dict[str, Any]:
    row = one(conn, """INSERT INTO encryption_statements (tenant_id, asset_id, at_rest, in_transit, note, stated_by)
                       VALUES (:t, CAST(:a AS uuid), :r, :i, :n, :by)
                       RETURNING id::text AS id, asset_id::text AS asset_id, at_rest, in_transit, created_at""",
              t=tenant_id, a=body.asset_id, r=body.at_rest, i=body.in_transit, n=body.note, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="encryption.posture.stated", object_type="encryption_statement",
          object_id=row["id"], correlation_id=request_id)
    return {**row, "kind": "a person's statement; nothing was measured"}
