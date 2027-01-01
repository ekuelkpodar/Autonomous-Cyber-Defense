"""Identity inventory with an access review (capability 041). Read-only towards everything outside this platform.

The inventory states which identity is authorized for which asset. A review is a person's recorded decision about one
such authorization: keep it, or flag it for removal. A decision changes nothing: the authorization is the inventory's
and stays until the tenant's own systems change and a later import no longer states it. The view shows, for each
authorization, the newest decision and how old it is, derived on each read.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.audit import audit
from packages.core.db import one, rows

ACCESS_REVIEW_VERSION = "access-review-1.0"
PAIR_CAP = 5_000
DEFAULT_DAYS, MAX_DAYS = 90, 730

CAUTION = ("An authorization is what the imported inventory states; it is not a record of use, and the platform reads no directory. A "
           "decision is one person's record: 'flag for removal' removes nothing, here or anywhere else.")

_PAIRS = """SELECT x.identity_id::text AS identity_id, x.asset_id::text AS asset_id, i.external_id AS identity, i.principal_type, i.display_name,
                   i.status, i.owner, i.roles, a.external_id AS asset, a.name AS asset_name, a.criticality
            FROM identity_assets x JOIN identities i ON i.id = x.identity_id JOIN assets a ON a.id = x.asset_id
            ORDER BY i.external_id, a.external_id LIMIT :n"""
_LATEST = """SELECT DISTINCT ON (identity_id, asset_id) identity_id::text AS identity_id, asset_id::text AS asset_id, decision, note,
                    reviewed_by::text AS reviewed_by, created_at
             FROM access_review_decisions WHERE identity_id = ANY(CAST(:i AS uuid[]))
             ORDER BY identity_id, asset_id, created_at DESC"""


class AccessReviewError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        self.code, self.message, self.status = code, message, status


def review(conn: Connection, within_days: int = DEFAULT_DAYS, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    base = {"access_review_version": ACCESS_REVIEW_VERSION, "caution": CAUTION, "within_days": within_days,
            "read_limits": {"authorizations": PAIR_CAP}}
    pairs = rows(conn, _PAIRS, n=PAIR_CAP + 1)
    if len(pairs) > PAIR_CAP:
        return {**base, "complete": None, "items": [], "reason": f"More than {PAIR_CAP} authorizations; nothing is judged on a part of them."}
    latest = {(d["identity_id"], d["asset_id"]): d
              for d in rows(conn, _LATEST, i=sorted({p["identity_id"] for p in pairs}))} if pairs else {}
    items = []
    for p in pairs:
        d = latest.get((p["identity_id"], p["asset_id"]))
        age = None if d is None else (now - d["created_at"]).days
        state = ("never_reviewed" if d is None else "flagged_for_removal_and_still_stated" if d["decision"] == "flag_for_removal"
                 else "kept_within_period" if age is not None and age <= within_days else "kept_longer_ago")
        items.append({"identity": {"id": p["identity_id"], "external_id": p["identity"], "kind": p["principal_type"],
                                   "display_name": p["display_name"], "status": p["status"], "owner": p["owner"], "roles": p["roles"]},
                      "asset": {"id": p["asset_id"], "external_id": p["asset"], "name": p["asset_name"], "criticality": p["criticality"]},
                      # An identity the inventory does not call active that is still authorized: stated, not judged.
                      "identity_not_active": p["status"] != "active", "state": state,
                      "last_decision": None if d is None else {"decision": d["decision"], "at": d["created_at"], "by": d["reviewed_by"],
                                                               "note": d["note"], "days_ago": age}})
    states = ("never_reviewed", "kept_within_period", "kept_longer_ago", "flagged_for_removal_and_still_stated")
    return {**base, "complete": True, "items": items,
            "totals": {"authorizations": len(items), "identities": len({i["identity"]["id"] for i in items}),
                       "identity_not_active": sum(1 for i in items if i["identity_not_active"]),
                       **{s: sum(1 for i in items if i["state"] == s) for s in states}}}


def decide(conn: Connection, tenant_id: str, actor_id: str, body: Any, request_id: str | None) -> dict[str, Any]:
    # The pair is looked up on the tenant's connection: a decision is only ever about an authorization the inventory states.
    pair = one(conn, "SELECT 1 AS x FROM identity_assets WHERE identity_id = CAST(:i AS uuid) AND asset_id = CAST(:a AS uuid)",
               i=body.identity_id, a=body.asset_id)
    if pair is None:
        raise AccessReviewError("not_found", "The inventory states no such authorization.", 404)
    row = one(conn, """INSERT INTO access_review_decisions (tenant_id, identity_id, asset_id, decision, note, reviewed_by)
                       VALUES (:t, :i, :a, :d, :n, :by)
                       RETURNING id::text AS id, identity_id::text AS identity_id, asset_id::text AS asset_id, decision, note, created_at""",
              t=tenant_id, i=body.identity_id, a=body.asset_id, d=body.decision, n=body.note, by=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"access_review.{body.decision}", object_type="access_review_decision",
          object_id=row["id"], correlation_id=request_id)
    return {**row, "effect": "recorded only: nothing was removed or changed"}
