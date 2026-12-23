"""What one delegation grants, next to what was requested under it from this service.

Read-only and bounded: one constant query over the tenant's newest decisions inside a fixed window. A request is
a decision record here, nothing more. "Allowed" is this service's answer, not a record that the action took
place; "not requested here" is not "unused", because an agent that does not ask this service leaves no record.
The comparison uses the delegation's limits as they are now, so a request made before a limit changed is still
read against today's limits. Nothing here is a score, an alert or a recommendation to narrow a grant.
"""
from typing import Any

from sqlalchemy import Connection

from packages.core.db import one, rows

GRANT_USE_VERSION = "grant-requests-1.0"
WINDOW_DAYS = 30
DECISION_CAP = 10000
# decision column -> the delegation list it is compared with
DIMENSIONS = (("action", "action", "allowed_actions"), ("tool", "tool_ref", "allowed_tools"),
              ("resource", "resource_ref", "resource_refs"), ("destination", "destination_ref", "destination_refs"))
_OUTCOMES = {"ALLOW": "allowed", "DENY": "denied", "REQUIRE_REVIEW": "held"}


def _state(c: dict[str, int]) -> str:
    if c["allowed"]:
        return "requested_and_allowed"
    return "requested_never_allowed" if c["requests"] else "not_requested_here"


def compare(conn: Connection, delegation_id: str) -> dict[str, Any] | None:
    grant = one(conn, """SELECT external_id, allowed_actions, allowed_tools, resource_refs, destination_refs, revoked_at, expires_at
                         FROM ai_delegations WHERE id = CAST(:i AS uuid)""", i=delegation_id)
    if grant is None:
        return None
    recent = rows(conn, """SELECT delegation_ref, action, tool_ref, resource_ref, destination_ref, outcome, mode, decided_at
                           FROM (SELECT delegation_ref, action, tool_ref, resource_ref, destination_ref, outcome, mode, decided_at
                                 FROM ai_decisions WHERE created_at >= now() - make_interval(days => :d)
                                 ORDER BY created_at DESC, id DESC LIMIT :cap) newest""", d=WINDOW_DAYS, cap=DECISION_CAP + 1)
    capped = len(recent) > DECISION_CAP
    mine = [r for r in recent[:DECISION_CAP] if r["delegation_ref"] == grant["external_id"]]
    out: dict[str, Any] = {}
    for name, column, granted_key in DIMENSIONS:
        seen: dict[str, dict[str, Any]] = {}
        for r in mine:
            value = r[column]
            if value is None:
                continue
            c = seen.setdefault(value, {"requests": 0, "allowed": 0, "denied": 0, "held": 0, "last_request_at": None})
            c["requests"] += 1
            if r["outcome"] in _OUTCOMES:             # an outcome this view does not know is a request, and nothing more
                c[_OUTCOMES[r["outcome"]]] += 1
            if c["last_request_at"] is None or r["decided_at"] > c["last_request_at"]:
                c["last_request_at"] = r["decided_at"]
        granted = sorted(set(grant[granted_key]))
        empty = {"requests": 0, "allowed": 0, "denied": 0, "held": 0, "last_request_at": None}
        out[name] = {
            "granted": [{"value": v, **(seen.get(v) or empty), "state": _state(seen.get(v) or empty)} for v in granted],
            "requested_outside_grant": [{"value": v, **c} for v, c in sorted(seen.items()) if v not in granted]}
    modes = sorted({r["mode"] for r in mine})
    return {"version": GRANT_USE_VERSION, "external_id": grant["external_id"], "window_days": WINDOW_DAYS,
            "decisions_examined": min(len(recent), DECISION_CAP), "decision_cap": DECISION_CAP, "capped": capped,
            "requests_under_this_delegation": len(mine), "modes": modes, **out,
            "complete": None if capped else True,
            "note": f"Requests sent to this service in the last {WINDOW_DAYS} days, read against the delegation's limits as they are "
                    "now. An allow answer is not a record that the action took place" + (" (in SHADOW it is a 'would allow')"
                                                                                         if "SHADOW" in modes else "") +
                    ". 'Not requested here' does not mean unused: an agent that does not ask this service leaves no record."
                    + (f" Only the newest {DECISION_CAP} decisions were examined, so counts may be low and an item shown as not "
                       "requested may have been requested earlier in the window." if capped else "")}
