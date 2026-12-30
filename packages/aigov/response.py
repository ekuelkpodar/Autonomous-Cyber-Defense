"""Where an incident stands in its AI response (directive of 2026-12-29, section 23).

Nothing here is stored: the stage is derived on every read from the incident's own status and the containments that
name it, and each step shown is a stored fact with its time and person. No step follows from the absence of alerts,
and nothing here closes, reopens or changes an incident. ``closing_problems`` is what the close route asks before
it lets a person close one.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.db import one, rows

STAGES = ("detected", "investigating", "containment_proposed", "authorized", "contained", "recovering", "verifying", "recovered", "closed")
DISPOSITIONS = {"confirmed_policy_violation": "A request against policy was confirmed.",
                "authorized_activity": "The activity was authorized; the policy or the grant needs review.",
                "false_positive": "The rule fired on something it should not have.",
                "insufficient_evidence": "The records do not allow a conclusion.",
                "duplicate": "Another incident covers it.",
                "exercise": "A test or exercise."}
# A containment's shown state to the stage of the response, and what still has to happen before the incident may be closed.
_OF = {"proposed": ("containment_proposed", "A containment is proposed and undecided: have it decided or withdraw it."),
       "authorized": ("authorized", "A containment is authorized and not applied: apply it or withdraw it."),
       "applied": ("contained", "A {w} is in effect: release it or wait for its lease to end."),
       "lease_ended": ("recovering", "A {w} ended with its lease and has not been closed: release it, then have it verified."),
       "released": ("verifying", "A {w} was released and is not verified: a person who did not apply it has to verify."),
       "verification_failed": ("verifying", None),
       "verified": ("recovered", None)}


def _containments(conn: Connection, incident_id: str, now: datetime) -> list[dict[str, Any]]:
    got = rows(conn, """SELECT c.id, c.agent_ref, c.delegation_ref, c.tool_ref, c.action, c.status, c.created_at, c.proposed_by,
                               c.decided_at, c.decided_by,
                               c.applied_at, c.applied_by, c.expires_at, c.authorization_expires_at, c.released_at, c.released_by,
                               c.release_kind, c.verified_at, c.verified_by,
                               c.simulation_id, s.created_at AS simulated_at, c.verification -> 'verdict' AS verdict
                        FROM ai_containments c JOIN ai_simulations s ON s.id = c.simulation_id
                        WHERE c.incident_id = CAST(:i AS uuid) ORDER BY c.created_at, c.id LIMIT 50""", i=incident_id)
    for c in got:
        c["word"] = {"suspend_delegation": "suspension", "block_agent_tool": "tool block",
                     "route_to_manual_review": "routing to review"}.get(c["action"], "pause")
        c["state"] = ("lease_ended" if c["status"] == "applied" and c["expires_at"] <= now
                      else "authorization_expired" if c["status"] == "authorized" and c["authorization_expires_at"] <= now else c["status"])
    return got


def _steps(c: dict[str, Any]) -> list[dict[str, Any]]:
    ref = {"containment_id": str(c["id"]), "agent": c["agent_ref"], "delegation": c["delegation_ref"], "tool": c["tool_ref"]}
    out = [{"step": "what-if stored", "at": c["simulated_at"], "by": None, **ref},
           {"step": "containment proposed", "at": c["created_at"], "by": c["proposed_by"], **ref}]
    if c["decided_at"]:
        out.append({"step": {"rejected": "containment rejected"}.get(c["status"], "containment authorized"), "at": c["decided_at"],
                    "by": c["decided_by"], **ref})
    if c["applied_at"]:
        out.append({"step": f"{c['word']} applied", "at": c["applied_at"], "by": c["applied_by"], **ref})
    if c["released_at"]:
        out.append({"step": f"{c['word']} closed after its lease ended" if c["release_kind"] == "lease_ended" else f"{c['word']} released",
                    "at": c["released_at"], "by": c["released_by"], **ref})
    elif c["state"] == "lease_ended":
        out.append({"step": "lease ended", "at": c["expires_at"], "by": None, **ref})
    if c["verified_at"]:
        out.append({"step": f"verification: {c['verdict'] or c['status']}", "at": c["verified_at"], "by": c["verified_by"], **ref})
    return out


def stage(conn: Connection, incident_id: str, now: datetime | None = None) -> dict[str, Any] | None:
    now = now or datetime.now(UTC)
    inc = one(conn, "SELECT id, status, disposition_code, created_at, updated_at FROM incidents WHERE id = CAST(:i AS uuid)", i=incident_id)
    if inc is None:
        return None
    cs = _containments(conn, incident_id, now)
    live = [c for c in cs if c["state"] in _OF]                           # rejected, withdrawn and expired authorizations lead nowhere
    problems = [f"{_OF[c['state']][1].format(w=c['word'])} (agent {c['agent_ref']}"
                + (f", delegation {c['delegation_ref']})" if c["delegation_ref"] else f", tool {c['tool_ref']})" if c["tool_ref"] else ")")
                for c in live if _OF[c["state"]][1]]
    failed = [c for c in live if c["state"] == "verification_failed"]
    if inc["status"] == "closed":
        current = "closed"
    elif live:
        current = min((_OF[c["state"]][0] for c in live), key=STAGES.index)   # the least advanced containment decides
    else:
        current = "detected" if inc["status"] == "open" else "investigating"
    return {"incident_id": str(inc["id"]), "incident_status": inc["status"], "disposition_code": inc["disposition_code"], "stage": current,
            "stages": list(STAGES), "has_containment": bool(cs),
            "steps": sorted((s for c in cs for s in _steps(c)), key=lambda s: (s["at"], s["step"])),
            "containments": [{"id": str(c["id"]), "agent": c["agent_ref"], "delegation": c["delegation_ref"], "tool": c["tool_ref"],
                             "action": c["action"], "state": c["state"]} for c in cs],
            "closing_problems": problems, "disposition_needed_to_close": bool(cs), "dispositions": DISPOSITIONS,
            "verification_failed": [str(c["id"]) for c in failed],
            "note": "Derived from stored records on this read. A stage says what was recorded, not that an agent outside this service is "
                    "constrained or restored. Nothing here closes an incident, and no stage follows from a lack of new alerts."
                    + (" A verification failed: closing is possible, but the incident then records no verified recovery." if failed else "")}


def closing_problems(conn: Connection, incident_id: str, disposition_code: str | None) -> list[str]:
    """Why this incident may not be closed now. Empty for an incident no containment names."""
    s = stage(conn, incident_id)
    if s is None or not s["has_containment"]:
        return []
    return s["closing_problems"] + ([] if disposition_code else ["An incident with a containment needs a disposition code to be closed."])
