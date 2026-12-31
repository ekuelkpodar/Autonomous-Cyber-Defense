"""Non-human identities and who answers for them (capability 044): one read-only inventory over three kinds of record.

* service and agent identities from the imported inventory, with the owner the inventory states;
* AI agents from the AI inventory, with the owner stated there;
* machine credentials registered with this platform, with the person who registered each.

An owner is a statement in the tenant's own inventory. Nothing here checks that the owner exists, agrees or is still in
the organisation, and nothing connects to a directory. A missing owner is reported as "none stated" against the number of
records it was looked for in; it is not an alert and feeds no score.
"""
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.db import rows

NONHUMAN_VERSION = "non-human-identity-1.0"
ROW_CAP = 5_000             # per kind; a kind that holds more is not listed in part

_IDENTITIES = """
SELECT i.id::text AS id, i.external_id, i.principal_type, i.display_name, i.status, i.roles, i.owner,
       (SELECT count(*) FROM identity_assets x WHERE x.identity_id = i.id) AS authorized_assets,
       ARRAY(SELECT g.external_id FROM ai_agents g WHERE g.identity_id = i.id ORDER BY 1) AS ai_agents
FROM identities i WHERE i.principal_type IN ('service', 'agent') ORDER BY i.external_id LIMIT :n"""
_AGENTS = """SELECT g.id::text AS id, g.external_id, g.name, g.owner, g.status, g.approval_state, g.environment, i.external_id AS identity
             FROM ai_agents g LEFT JOIN identities i ON i.id = g.identity_id ORDER BY g.external_id LIMIT :n"""
_CREDENTIALS = """SELECT id::text AS id, name, kind, created_at, created_by::text AS registered_by, revoked_at, agent_ref
                  FROM machine_credentials ORDER BY created_at, id LIMIT :n"""

CAUTION = ("An owner is what the tenant's inventory states. It is not checked against a directory, and a record with an owner is "
           "not thereby reviewed or approved. A machine credential has no owner field: the person who registered it is shown instead.")


def _stated(v: Any) -> str | None:
    return v.strip() if isinstance(v, str) and v.strip() else None


def _section(found: list[dict[str, Any]], shape: Any, owner: Any) -> dict[str, Any]:
    if len(found) > ROW_CAP:
        return {"complete": None, "items": [], "reason": f"More than {ROW_CAP} records of this kind; none is listed from a part of them."}
    items = [shape(r) for r in found]
    with_owner = sum(1 for r in found if owner(r))
    return {"complete": True, "items": items, "total": len(items), "owner_stated": with_owner, "no_owner_stated": len(items) - with_owner}


def inventory(conn: Connection) -> dict[str, Any]:
    identities = _section(rows(conn, _IDENTITIES, n=ROW_CAP + 1), lambda r: {
        "id": r["id"], "external_id": r["external_id"], "kind": r["principal_type"], "display_name": r["display_name"], "status": r["status"],
        "roles": r["roles"], "authorized_assets": int(r["authorized_assets"]), "owner": _stated(r["owner"]),
        # AI agents that name this identity. An agent's owner is that agent's (see the agents below); it is never copied here.
        "ai_agents": list(r["ai_agents"])}, lambda r: _stated(r["owner"]))
    agents = _section(rows(conn, _AGENTS, n=ROW_CAP + 1), lambda r: {
        "id": r["id"], "external_id": r["external_id"], "name": r["name"], "status": r["status"], "approval_state": r["approval_state"],
        "environment": r["environment"], "identity": r["identity"], "owner": _stated(r["owner"])}, lambda r: _stated(r["owner"]))
    found = rows(conn, _CREDENTIALS, n=ROW_CAP + 1)
    if len(found) > ROW_CAP:
        credentials: dict[str, Any] = {"complete": None, "items": [],
                                       "reason": f"More than {ROW_CAP} credentials; none is listed from a part of them."}
    else:
        credentials = {"complete": True, "total": len(found), "active": sum(1 for r in found if r["revoked_at"] is None),
                       "items": [{"id": r["id"], "name": r["name"], "kind": r["kind"], "registered_at": r["created_at"],
                                  "registered_by": r["registered_by"], "revoked": r["revoked_at"] is not None, "agent_ref": r["agent_ref"]}
                                 for r in found]}
    return {"inventory_version": NONHUMAN_VERSION, "caution": CAUTION, "read_limits": {"per_kind": ROW_CAP},
            "inventory_identities": identities, "ai_agents": agents, "machine_credentials": credentials}
