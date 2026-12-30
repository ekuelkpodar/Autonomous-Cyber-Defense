"""Local, reversible containment of an AI agent (owner directive of 2026-12-29, section 24).

What exists: one action, ``pause_agent``. While a containment is applied and its lease has not ended, the decision
service denies every request of that agent with ``agent_paused_by_containment``. That is all it does: the agent's own
record is not changed, so "restore" is the lease ending or a release, after which the unchanged record decides again.

What it is not: it stops nothing outside this application. Only requests sent to this service are decided here; an
agent that does not route its tool calls through it is not constrained by a pause.

The order is fixed: proposed (with an alert that names the agent and a stored what-if of pausing it), authorized by a
different person, applied in LOCAL_ENFORCE for a bounded lease, released or ended, verified by a person who did not
apply it. Verification re-evaluates two stored requests of the agent without recording a decision or using budget:
one allowed before the pause (expected to be allowed again) and the denied one the alert holds (expected to stay
denied). A probe that is missing is "insufficient", never "verified". No step is taken by a model, a rule or a score.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.aigov import autonomy, service
from packages.aigov import decide as D
from packages.aigov.contracts import ProposalIn
from packages.core.audit import audit
from packages.core.db import jdump, one, rows, scalar
from packages.core.hashing import sha256_json

ACTION_VERSION = "pause-agent-1.0"
PAUSED = "agent_paused_by_containment"
SUSPENDED = "delegation_suspended_by_containment"
BLOCKED = "tool_blocked_for_agent_by_containment"
HELD = "held_for_review_by_containment"
VERSIONS = {"pause_agent": ACTION_VERSION, "suspend_delegation": "suspend-delegation-1.0", "block_agent_tool": "block-agent-tool-1.0",
            "route_to_manual_review": "route-to-manual-review-1.0"}
EFFECT_REASON = {"pause_agent": PAUSED, "suspend_delegation": SUSPENDED, "block_agent_tool": BLOCKED, "route_to_manual_review": HELD}
# What a request allowed before must be decided as while the containment is in effect.
EFFECT_OUTCOME = {"pause_agent": "DENY", "suspend_delegation": "DENY", "block_agent_tool": "DENY", "route_to_manual_review": "REQUIRE_REVIEW"}
# The what-if a proposal must name: a stored what-if of exactly the action (for a tool block, of that tool for that agent).
# Routing to review makes no record unavailable, so no what-if models it; it names the what-if of the pause, which is what
# would stop if nobody reviewed a held request, and is worded so.
WHAT_IF = {"pause_agent": "paused_agent", "suspend_delegation": "revoked_delegation", "block_agent_tool": "agent_tool_unavailable",
           "route_to_manual_review": "paused_agent"}
WORD = {"pause_agent": "pause", "suspend_delegation": "suspension", "block_agent_tool": "tool block",
        "route_to_manual_review": "routing to review"}
AUTHORIZATION_TTL = timedelta(minutes=60)
MAX_IN_EFFECT_PER_TENANT = 5          # impact budget: how many agents of a tenant may be paused at once
MAX_APPLIED_PER_AGENT_PER_DAY = 3     # frequency budget: a loop of pause, release, pause stops here
OPEN = ("proposed", "authorized", "applied")

# The typed catalog. Only an action with a handler and a test is implemented; the rest are named so the gap is visible.
ACTIONS: tuple[dict[str, Any], ...] = (
    {"id": "pause_agent", "version": ACTION_VERSION, "implemented": True, "target": "one agent of this tenant's AI inventory",
     "effect": "While in effect, this service denies every request of the agent. Nothing outside this application is touched.",
     "preconditions": ["an alert of this tenant whose stored decision names the agent", "a stored what-if of pausing this agent",
                       "authorization by a person other than the proposer, not older than 60 minutes",
                       "gateway mode LOCAL_ENFORCE", "no other open containment of the agent",
                       f"at most {MAX_IN_EFFECT_PER_TENANT} agents paused at once",
                       f"at most {MAX_APPLIED_PER_AGENT_PER_DAY} pauses of one agent in 24 hours"],
     "max_minutes": 240, "reversible": True,
     "rollback": "Release it, or let the lease end. The agent's record was never changed, so nothing has to be written back.",
     "verification": "Two stored requests of the agent are evaluated again without being recorded: one allowed before the pause, and "
                     "the denied one the alert holds."},
    {"id": "suspend_delegation", "version": VERSIONS["suspend_delegation"], "implemented": True,
     "target": "one delegation of one agent of this tenant's AI inventory",
     "effect": "While in effect, this service denies every request made under the delegation or under one derived from it. The agent's "
               "other delegations are not affected, the delegation's record is not changed, and nothing outside this application is touched.",
     "preconditions": ["an alert of this tenant whose stored decision names the agent and this delegation",
                       "a stored what-if of this delegation being unavailable", "the preconditions of pause_agent from authorization on"],
     "max_minutes": 240, "reversible": True,
     "rollback": "Release it, or let the lease end. The delegation's record was never changed.",
     "verification": "As for pause_agent, with the allowed request taken from the requests made under this delegation."},
    {"id": "block_agent_tool", "version": VERSIONS["block_agent_tool"], "implemented": True,
     "target": "one tool, for one agent of this tenant's AI inventory",
     "effect": "While in effect, this service denies every request of the agent that names the tool, in any version. The agent's other "
               "requests and every other agent's use of the tool are not affected, the tool's record is not changed, and nothing outside "
               "this application is touched.",
     "preconditions": ["an alert of this tenant whose stored decision names the agent and this tool",
                       "a stored what-if of this tool being unavailable to this agent",
                       "the preconditions of pause_agent from authorization on"],
     "max_minutes": 240, "reversible": True,
     "rollback": "Release it, or let the lease end. Neither the tool's nor the agent's record was changed.",
     "verification": "As for pause_agent, with the allowed request taken from the agent's requests that named this tool."},
    {"id": "route_to_manual_review", "version": VERSIONS["route_to_manual_review"], "implemented": True,
     "target": "one agent of this tenant's AI inventory",
     "effect": "While in effect, a request of the agent that this service would allow is held for a second person instead: the review "
               "of one identical request, which releases it once when the agent asks again. What would be denied stays denied. Softer "
               "than a pause; nothing outside this application is touched.",
     "preconditions": ["an alert of this tenant whose stored decision names the agent",
                       "a stored what-if of pausing this agent (what would stop if nobody reviewed a held request: the most that could "
                       "be lost, not what this action does)", "the preconditions of pause_agent from authorization on"],
     "max_minutes": 240, "reversible": True,
     "rollback": "Release it, or let the lease end. The agent's record was never changed. A review opened while it was in effect stays "
                 "open until it is decided or expires.",
     "verification": "As for pause_agent: the request allowed before must be allowed again without a review."},
    {"id": "disable_demo_tool", "implemented": False,
     "reason": "Not built: denying a tool to every agent of a tenant is wider than a pause of one agent and waits for an owner decision. "
               "block_agent_tool is the narrow form."},
    *({"id": i, "implemented": False, "reason": "No handler and no test exist for this action; it cannot be proposed."}
      for i in ( "quarantine_document", "quarantine_memory_revision", "enforce_spending_limit",
                "circuit_breaker", "restore_memory_revision", "restore_vector_index")),
)
NOTE = ("A pause is enforced only by this service's own decisions. An agent that does not send its requests here is not constrained by it. "
        "Authorization of a containment authorizes nothing outside this application.")


class ContainmentError(Exception):
    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)


_VIEW = """SELECT c.*, a.name AS agent_name, al.title AS alert_title, al.rule_id AS alert_rule,
                  pu.email AS proposed_by_email, du.email AS decided_by_email, au.email AS applied_by_email,
                  ru.email AS released_by_email, vu.email AS verified_by_email
           FROM ai_containments c JOIN ai_agents a ON a.id = c.agent_id JOIN alerts al ON al.id = c.alert_id
           LEFT JOIN users pu ON pu.id = c.proposed_by LEFT JOIN users du ON du.id = c.decided_by LEFT JOIN users au ON au.id = c.applied_by
           LEFT JOIN users ru ON ru.id = c.released_by LEFT JOIN users vu ON vu.id = c.verified_by"""


def _shown(r: dict[str, Any], now: datetime) -> dict[str, Any]:
    in_effect = r["status"] == "applied" and r["expires_at"] > now
    state = r["status"]
    if r["status"] == "applied" and not in_effect:
        state = "lease_ended"                      # derived: the pause is over, the row has not been closed by a person yet
    elif r["status"] == "authorized" and r["authorization_expires_at"] <= now:
        state = "authorization_expired"
    word = WORD.get(r["action"], "pause")
    return {**r, "state": state, "in_effect": in_effect, "external_effect": "none",
            "next": {"proposed": "A person other than the proposer authorizes or rejects it.",
                     "authorized": f"The {word} can be applied until the authorization expires.",
                     "authorization_expired": "Nothing can be applied with it; propose again.",
                     "applied": "In effect until the lease ends or it is released.",
                     "lease_ended": f"The {word} is over. Close it with a release, then verify.",
                     "released": "A person who did not apply it verifies the result.",
                     "verification_failed": "Read the probes; verification can be run again."}.get(state)}


def get(conn: Connection, containment_id: str, now: datetime | None = None) -> dict[str, Any] | None:
    r = one(conn, _VIEW + " WHERE c.id = CAST(:i AS uuid)", i=containment_id)
    return _shown(r, now or datetime.now(UTC)) if r else None


def listing(conn: Connection, now: datetime | None = None, limit: int = 100) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    got = rows(conn, _VIEW + " ORDER BY c.created_at DESC, c.id LIMIT :n", n=limit)
    return {"items": [_shown(r, now) for r in got], "total": scalar(conn, "SELECT count(*) FROM ai_containments"), "limit": limit,
            "in_effect": scalar(conn, "SELECT count(*) FROM ai_containments WHERE status = 'applied' AND expires_at > :now", now=now),
            "note": NOTE}


def _locked(conn: Connection, containment_id: str, expected_version: int, *allowed: str) -> dict[str, Any]:
    r = one(conn, "SELECT * FROM ai_containments WHERE id = CAST(:i AS uuid) FOR UPDATE", i=containment_id)
    if r is None:
        raise ContainmentError(404, "not_found", "Containment not found.")
    if r["version"] != expected_version:
        raise ContainmentError(409, "version_conflict", "This containment was changed by someone else. Read it again.")
    if r["status"] not in allowed:
        raise ContainmentError(409, "wrong_state", f"This step is not possible while the containment is {r['status']}.")
    return r


def _step(conn: Connection, tenant_id: str, actor_id: str, r: dict[str, Any], action: str, sets: str, reason: str,
          decision: str = "allow", **params: Any) -> dict[str, Any]:
    one(conn, f"UPDATE ai_containments SET {sets}, updated_at = now(), version = version + 1 WHERE id = :i RETURNING id",   # noqa: S608 - constant text
        i=r["id"], **params)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=action, object_type="ai_containment", object_id=str(r["id"]),
          decision=decision, reason=reason, policy_version=D.AI_POLICY_VERSION, evidence_refs=[str(r["alert_id"]), str(r["simulation_id"])])
    return get(conn, str(r["id"])) or {}


def propose(conn: Connection, tenant_id: str, actor_id: str, body: Any) -> dict[str, Any]:
    if (body.action == "suspend_delegation") != (body.delegation_ref is not None):
        raise ContainmentError(422, "delegation_ref_mismatch", "Name a delegation for suspend_delegation, and only for it.")
    if (body.action == "block_agent_tool") != (body.tool_ref is not None):
        raise ContainmentError(422, "tool_ref_mismatch", "Name a tool for block_agent_tool, and only for it.")
    digest = sha256_json({"action": body.action, "agent": body.agent_ref, "alert": str(body.alert_id), "simulation": str(body.simulation_id),
                          **({"delegation": body.delegation_ref} if body.delegation_ref else {}),
                          **({"tool": body.tool_ref} if body.tool_ref else {}),
                          "incident": str(body.incident_id) if body.incident_id else None, "lease": body.lease_minutes, "reason": body.reason})
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-containment:{tenant_id}:{body.agent_ref}")
    same = one(conn, "SELECT id, request_digest FROM ai_containments WHERE idempotency_key = :k", k=body.idempotency_key)
    if same:
        if same["request_digest"] != digest:
            raise ContainmentError(409, "idempotency_key_reused", "This key was used for a different proposal. Nothing was stored.")
        return {**(get(conn, str(same["id"])) or {}), "repeat": True}
    agent = one(conn, """SELECT g.id, g.external_id, s.safety_class FROM ai_agents g JOIN assets s ON s.id = g.asset_id
                         WHERE g.external_id = :e""", e=body.agent_ref)
    if agent is None:
        raise ContainmentError(404, "agent_not_found", "No agent with this reference is in the AI inventory.")
    # A proposal is a person's step and possible in any mode, so the ceiling is asked as if the gateway enforced: what is
    # checked here is the asset. The mode is checked when the containment is applied.
    ok, limit = autonomy.allows(body.action, "policy_denial", "LOCAL_ENFORCE", agent["safety_class"])
    if not ok:
        raise ContainmentError(409, "autonomy_ceiling", f"Not possible for this agent (at most {limit['level']}, {limit['name']}): "
                               + " ".join(limit["caps"]))
    alert = one(conn, "SELECT id, evidence FROM alerts WHERE id = :i", i=body.alert_id)
    if alert is None:
        raise ContainmentError(404, "alert_not_found", "Alert not found.")
    grant = None
    if body.delegation_ref:
        grant = one(conn, "SELECT id, external_id FROM ai_delegations WHERE external_id = :e AND agent_id = :a", e=body.delegation_ref, a=agent["id"])
        if grant is None:
            raise ContainmentError(404, "delegation_not_found", "This agent has no delegation with this reference.")
    if body.tool_ref and not scalar(conn, "SELECT 1 FROM ai_tools WHERE external_id = :e LIMIT 1", e=body.tool_ref):
        raise ContainmentError(404, "tool_not_found", "No tool with this reference is in the AI inventory.")
    names = scalar(conn, """SELECT 1 FROM ai_decisions WHERE alert_id = :al AND agent_id = :a AND outcome = 'DENY'
                            AND (CAST(:d AS text) IS NULL OR delegation_ref = :d) AND (CAST(:tl AS text) IS NULL OR tool_ref = :tl)
                            LIMIT 1""", al=alert["id"], a=agent["id"], d=body.delegation_ref, tl=body.tool_ref)
    if not names:
        raise ContainmentError(422, "evidence_does_not_name_agent", "The alert holds no denied request of this agent"
                               + (" under this delegation" if grant else " that names this tool" if body.tool_ref else "")
                               + ", so it is not evidence for this containment. "
                               "An alert raised from a reported event alone cannot support a containment.")
    sim = one(conn, "SELECT id, scenario FROM ai_simulations WHERE id = :i", i=body.simulation_id)
    target = body.delegation_ref or body.tool_ref or body.agent_ref
    if (sim is None or sim["scenario"].get("kind") != WHAT_IF[body.action] or sim["scenario"].get("ref") != target
            or (body.tool_ref and sim["scenario"].get("agent_ref") != body.agent_ref)):
        raise ContainmentError(422, "simulation_does_not_match", "A stored what-if of exactly this "
                               + ("delegation being unavailable" if grant else "tool being unavailable to this agent" if body.tool_ref
                                  else "agent being paused") + " is required. Run one under Digital twin and name it here.")
    if body.incident_id:
        inc = one(conn, """SELECT i.status, EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.incident_id = i.id AND ia.alert_id = :al) AS holds
                           FROM incidents i WHERE i.id = :i""", i=body.incident_id, al=alert["id"])
        if inc is None:
            raise ContainmentError(404, "incident_not_found", "Incident not found.")
        if inc["status"] == "closed" or not inc["holds"]:
            raise ContainmentError(409, "incident_not_usable", "The incident must be open and hold the alert the proposal names.")
    incident_id = body.incident_id
    if incident_id is None:                    # an exact join, not a guess: the one open incident that already holds this alert
        held = rows(conn, """SELECT i.id FROM incidents i JOIN incident_alerts ia ON ia.incident_id = i.id
                             WHERE ia.alert_id = :al AND i.status <> 'closed' ORDER BY i.id LIMIT 2""", al=alert["id"])
        incident_id = held[0]["id"] if len(held) == 1 else None
    busy = one(conn, """SELECT id, status FROM ai_containments WHERE agent_id = :a AND (status IN ('proposed','authorized')
                          OR (status = 'applied' AND released_at IS NULL)) LIMIT 1""", a=agent["id"])
    if busy:
        raise ContainmentError(409, "containment_open", f"This agent already has an open containment ({busy['status']}). Close it first.")
    row = one(conn, """INSERT INTO ai_containments (tenant_id, action, action_version, delegation_id, delegation_ref, tool_ref, agent_id,
                                                    agent_ref, alert_id, incident_id, simulation_id, reason, lease_minutes, idempotency_key,
                                                    request_digest, proposed_by)
                       VALUES (:t, :ac, :av, :g, :gr, :tl, :a, :ar, :al, :inc, :s, :r, :l, :k, :d, :u) RETURNING id""",
              tl=body.tool_ref, t=tenant_id, ac=body.action, av=VERSIONS[body.action], g=grant["id"] if grant else None,
              gr=grant["external_id"] if grant else None,
              a=agent["id"], ar=agent["external_id"], al=alert["id"], inc=incident_id,
              s=sim["id"], r=body.reason, l=body.lease_minutes, k=body.idempotency_key, d=digest, u=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.containment.propose", object_type="ai_containment", object_id=str(row["id"]),
          reason=f"{body.action} {target}" + (f" for agent {body.agent_ref}" if body.tool_ref else "") + f" for {body.lease_minutes} minutes",
          policy_version=D.AI_POLICY_VERSION,
          evidence_refs=[str(alert["id"]), str(sim["id"])])
    return get(conn, str(row["id"])) or {}


READINESS_AGENTS = 20        # agents with a denied request listed for one alert
READINESS_TARGETS = 10       # delegations, and tools, of one agent's denied requests for which the narrower what-if is looked up


def readiness(conn: Connection, alert_id: str) -> dict[str, Any] | None:
    """What a proposal that names this alert would find, per agent: read-only, and not a proposal. It lists the facts the
    proposal check reads (a denied request held by the alert, a stored what-if, an open containment, the asset's class)
    so that a person can see what is missing before proposing. It suggests no action and nothing reads its answer."""
    alert = one(conn, "SELECT id, status FROM alerts WHERE id = CAST(:i AS uuid)", i=alert_id)
    if alert is None:
        return None
    named = rows(conn, """SELECT a.id, a.external_id AS agent_ref, s.safety_class,
                                 array_agg(DISTINCT d.delegation_ref) FILTER (WHERE d.delegation_ref IS NOT NULL) AS delegations,
                                 array_agg(DISTINCT d.tool_ref) FILTER (WHERE d.tool_ref IS NOT NULL) AS tools
                          FROM ai_decisions d JOIN ai_agents a ON a.id = d.agent_id JOIN assets s ON s.id = a.asset_id
                          WHERE d.alert_id = :al AND d.outcome = 'DENY' GROUP BY a.id, a.external_id, s.safety_class
                          ORDER BY a.external_id LIMIT :n""", al=alert["id"], n=READINESS_AGENTS + 1)
    incidents = rows(conn, """SELECT i.id, i.status FROM incidents i JOIN incident_alerts ia ON ia.incident_id = i.id
                              WHERE ia.alert_id = :al AND i.status <> 'closed' ORDER BY i.id LIMIT 5""", al=alert["id"])
    # The stored what-ifs that could fit, read once for every agent, delegation and tool listed: the newest of each scenario.
    listed = named[:READINESS_AGENTS]
    refs = sorted({a["agent_ref"] for a in listed} | {g for a in listed for g in sorted(a["delegations"] or [])[:READINESS_TARGETS]}
                  | {t for a in listed for t in sorted(a["tools"] or [])[:READINESS_TARGETS]})
    stored = {(r["kind"], r["ref"], r["agent_ref"]): r["id"] for r in rows(conn, """
        SELECT DISTINCT ON (scenario->>'kind', scenario->>'ref', scenario->>'agent_ref')
               id, scenario->>'kind' AS kind, scenario->>'ref' AS ref, scenario->>'agent_ref' AS agent_ref
        FROM ai_simulations WHERE scenario->>'kind' = ANY(:k) AND scenario->>'ref' = ANY(:r)
        ORDER BY scenario->>'kind', scenario->>'ref', scenario->>'agent_ref', evaluated_at DESC""",
        k=sorted(set(WHAT_IF.values())), r=refs)} if refs else {}
    agents = []
    for a in listed:
        what_if = stored.get((WHAT_IF["pause_agent"], a["agent_ref"], None))
        busy = one(conn, """SELECT id, status FROM ai_containments WHERE agent_id = :a AND (status IN ('proposed','authorized')
                              OR (status = 'applied' AND released_at IS NULL)) LIMIT 1""", a=a["id"])
        ceilings = {m: autonomy.ceiling("policy_denial", m, a["safety_class"]) for m in autonomy.MODES}
        # The two narrower actions: what a proposal of each would find for the delegations and tools the denied requests named.
        grants, tools = sorted(a["delegations"] or []), sorted(a["tools"] or [])
        known = {r["external_id"] for r in rows(conn, "SELECT external_id FROM ai_delegations WHERE agent_id = :a AND external_id = ANY(:r)",
                                                a=a["id"], r=grants[:READINESS_TARGETS])}
        narrower = [{"action": "suspend_delegation", "target": g, "delegation_of_this_agent": g in known,
                     "what_if_stored": stored.get((WHAT_IF["suspend_delegation"], g, None))}
                    for g in grants[:READINESS_TARGETS]]
        narrower += [{"action": "block_agent_tool", "target": t,
                      "what_if_stored": stored.get((WHAT_IF["block_agent_tool"], t, a["agent_ref"]))}
                     for t in tools[:READINESS_TARGETS]]
        agents.append({
            "agent_ref": a["agent_ref"], "delegations_in_the_denied_requests": sorted(a["delegations"] or []),
            "tools_in_the_denied_requests": sorted(a["tools"] or []),
            "checks": [
                {"check": "the alert holds a denied request of this agent", "met": True},
                {"check": "a stored what-if of this agent being paused exists", "met": what_if is not None,
                 "detail": str(what_if) if what_if else "Run one under Digital twin."},
                {"check": "the agent has no open containment", "met": busy is None, "detail": f"{busy['status']}: {busy['id']}" if busy else None},
                {"check": "the agent's asset is not OT or safety-critical", "met": a["safety_class"] == "standard", "detail": a["safety_class"]},
            ],
            "narrower_actions": narrower,
            "narrower_actions_complete": len(grants) <= READINESS_TARGETS and len(tools) <= READINESS_TARGETS,
            "most_this_application_may_do": {m: {"level": c["level"], "name": c["name"]} for m, c in ceilings.items()}})
    return {"alert": {"id": alert["id"], "status": alert["status"]}, "agents": agents, "agents_complete": len(named) <= READINESS_AGENTS,
            "open_incidents_holding_the_alert": incidents,
            "incident_link": "one open incident holds the alert: a proposal would be linked to it" if len(incidents) == 1 else
                             "no single open incident holds the alert: a proposal names one or stays unlinked",
            "still_needed_from_people": ["a person proposes, with a reason and a lease", "another person authorizes",
                                         "the gateway is in LOCAL_ENFORCE when it is applied", "someone who did not apply it verifies"],
            "narrower_actions_note": "For each delegation and tool the denied requests named: whether the what-if a narrower containment "
                                     "needs is stored. The other checks listed for the agent apply to them as well. Listing an action "
                                     "here does not suggest it.",
            "hold_for_review_note": "Holding the agent's requests for review is checked against the same facts as a pause of the agent, "
                                    "including the what-if of the pause.",
            "note": "Read-only facts the proposal check would read. This is not a proposal and not advice to contain: an alert with a "
                    "denied request shows that this service refused something, not that the agent is compromised. An alert with no "
                    "denied request (for example one raised from a reported event) lists no agent and cannot support a containment."}


def decide(conn: Connection, tenant_id: str, actor_id: str, containment_id: str, decision: str, comment: str | None,
           expected_version: int, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    r = _locked(conn, containment_id, expected_version, "proposed")
    if str(r["proposed_by"]) == str(actor_id):
        raise ContainmentError(403, "own_proposal", "The person who proposed a containment cannot authorize or reject it.")
    if decision == "approve":
        return _step(conn, tenant_id, actor_id, r, "ai.containment.authorize",
                     "status = 'authorized', decided_by = :u, decided_at = :now, decision_comment = :c, authorization_expires_at = :x",
                     f"authorized {r['action']} {r['agent_ref']}", u=actor_id, now=now, c=comment, x=now + AUTHORIZATION_TTL)
    return _step(conn, tenant_id, actor_id, r, "ai.containment.reject",
                 "status = 'rejected', decided_by = :u, decided_at = :now, decision_comment = :c",
                 f"rejected {r['action']} {r['agent_ref']}", decision="deny", u=actor_id, now=now, c=comment)


def withdraw(conn: Connection, tenant_id: str, actor_id: str, containment_id: str, expected_version: int) -> dict[str, Any]:
    r = _locked(conn, containment_id, expected_version, "proposed", "authorized")
    return _step(conn, tenant_id, actor_id, r, "ai.containment.withdraw", "status = 'withdrawn'", f"withdrawn before it was applied ({r['status']})")


def _request_of(conn: Connection, tenant_id: str, d: dict[str, Any], now: datetime) -> dict[str, Any]:
    """Evaluate a stored request again, as it would be decided now. Nothing is recorded and no budget is used. The model
    version and tool manifest are the registered ones, because a decision does not keep what the request reported."""
    agent = one(conn, "SELECT model_version FROM ai_agents WHERE external_id = :e", e=d["agent_ref"]) or {}
    tool = one(conn, "SELECT manifest_sha256 FROM ai_tools WHERE external_id = :e AND tool_version = :v", e=d["tool_ref"], v=d["tool_version"]) or {}
    p = ProposalIn(request_id=d["request_id"], run_id=d["run_ref"], agent_ref=d["agent_ref"], task_ref=d["task_ref"],
                   delegation_ref=d["delegation_ref"], tool_ref=d["tool_ref"], tool_version=d["tool_version"],
                   manifest_sha256=tool.get("manifest_sha256"), model_version=agent.get("model_version"), action=d["action"],
                   resource_ref=d["resource_ref"], destination_ref=d["destination_ref"])
    facts, _ctx = service.resolve(conn, tenant_id, p, now)
    out = D.decide(facts)
    return {"decision_id": str(d["id"]), "request_id": d["request_id"], "action": d["action"], "tool_ref": d["tool_ref"],
            "resource_ref": d["resource_ref"], "destination_ref": d["destination_ref"], "decided_then": d["outcome"],
            "reason_then": (d["reason_codes"] or [None])[0], "evaluated_now": out.outcome, "reason_now": (list(out.reason_codes) or [None])[0]}


_DECISION = """SELECT id, request_id, run_ref, agent_ref, task_ref, delegation_ref, tool_ref, tool_version, action, resource_ref,
                      destination_ref, outcome, reason_codes FROM ai_decisions"""


def _probes(conn: Connection, tenant_id: str, r: dict[str, Any], now: datetime) -> dict[str, Any]:
    before = r["applied_at"] or now
    # For a suspended delegation the allowed request is one made under it; a request under another delegation shows what was left alone.
    # The same for a blocked tool: the allowed request named it; a request of the agent that named another tool was left alone.
    tool = r.get("tool_ref")
    allowed = one(conn, _DECISION + """ WHERE agent_id = :a AND outcome = 'ALLOW' AND decided_at < :b
                                        AND (CAST(:d AS text) IS NULL OR delegation_ref = :d) AND (CAST(:tl AS text) IS NULL OR tool_ref = :tl)
                                        ORDER BY decided_at DESC, id LIMIT 1""",
                  a=r["agent_id"], b=before, d=r["delegation_ref"], tl=tool)
    denied = one(conn, _DECISION + """ WHERE alert_id = :al AND agent_id = :a AND outcome = 'DENY' AND reason_codes->>0 NOT IN (:p, :s, :k)
                                       AND (CAST(:d AS text) IS NULL OR delegation_ref = :d) AND (CAST(:tl AS text) IS NULL OR tool_ref = :tl)
                                       ORDER BY decided_at DESC, id LIMIT 1""", al=r["alert_id"], a=r["agent_id"], p=PAUSED, s=SUSPENDED,
                 k=BLOCKED, d=r["delegation_ref"], tl=tool)
    other = other_tool = None
    if r["delegation_ref"]:
        other = one(conn, _DECISION + """ WHERE agent_id = :a AND outcome = 'ALLOW' AND decided_at < :b AND delegation_ref IS DISTINCT FROM :d
                                          ORDER BY decided_at DESC, id LIMIT 1""", a=r["agent_id"], b=before, d=r["delegation_ref"])
    if tool:
        other_tool = one(conn, _DECISION + """ WHERE agent_id = :a AND outcome = 'ALLOW' AND decided_at < :b AND tool_ref <> :tl
                                               ORDER BY decided_at DESC, id LIMIT 1""", a=r["agent_id"], b=before, tl=tool)
    return {"permitted": _request_of(conn, tenant_id, allowed, now) if allowed else None,
            "prohibited": _request_of(conn, tenant_id, denied, now) if denied else None,
            **({"other_delegation": _request_of(conn, tenant_id, other, now) if other else None} if r["delegation_ref"] else {}),
            **({"other_tool": _request_of(conn, tenant_id, other_tool, now) if other_tool else None} if tool else {}),
            "evaluated_at": now, "policy_version": D.AI_POLICY_VERSION,
            "how": "Stored requests evaluated again with the registered model version and tool manifest. Nothing was recorded, run or charged."}


def apply(conn: Connection, tenant_id: str, actor_id: str, containment_id: str, expected_version: int, mode: str,
          now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    if mode != "LOCAL_ENFORCE":
        raise ContainmentError(409, "not_enforcing", f"The AI gateway is in {mode} mode. A containment is applied only in LOCAL_ENFORCE.")
    r = _locked(conn, containment_id, expected_version, "authorized")
    safety = scalar(conn, "SELECT s.safety_class FROM ai_agents g JOIN assets s ON s.id = g.asset_id WHERE g.id = :a", a=r["agent_id"])
    ok, limit = autonomy.allows(r["action"], "policy_denial", mode, safety)        # the asset may have been reclassified since the proposal
    if not ok:
        raise ContainmentError(409, "autonomy_ceiling", f"Not possible for this agent now (at most {limit['level']}, {limit['name']}): "
                               + " ".join(limit["caps"]))
    if r["authorization_expires_at"] <= now:
        raise ContainmentError(409, "authorization_expired", "The authorization is older than 60 minutes. Propose the containment again.")
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-containment-apply:{tenant_id}")
    if scalar(conn, "SELECT count(*) FROM ai_containments WHERE status = 'applied' AND expires_at > :now", now=now) >= MAX_IN_EFFECT_PER_TENANT:
        raise ContainmentError(409, "impact_budget_reached", f"{MAX_IN_EFFECT_PER_TENANT} containments are in effect already. Release one first.")
    if scalar(conn, "SELECT count(*) FROM ai_containments WHERE agent_id = :a AND applied_at > :since", a=r["agent_id"],
              since=now - timedelta(hours=24)) >= MAX_APPLIED_PER_AGENT_PER_DAY:
        raise ContainmentError(409, "frequency_budget_reached", f"This agent was contained {MAX_APPLIED_PER_AGENT_PER_DAY} times in 24 hours. "
                               "A further containment needs a person to look at why; nothing was applied.")
    out = _step(conn, tenant_id, actor_id, r, "ai.containment.apply",
                "status = 'applied', applied_by = :u, applied_at = :now, expires_at = :x, policy_version = :pv",
                (f"suspended delegation {r['delegation_ref']}" if r["delegation_ref"]
                 else f"blocked tool {r['tool_ref']} for {r['agent_ref']}" if r["tool_ref"]
                 else f"routed requests of {r['agent_ref']} to manual review" if r["action"] == "route_to_manual_review"
                 else f"paused {r['agent_ref']}")
                + f" until {(now + timedelta(minutes=r['lease_minutes'])).isoformat()}",
                u=actor_id, now=now, x=now + timedelta(minutes=r["lease_minutes"]), pv=D.AI_POLICY_VERSION)
    # Did it do what it says? The request this agent was last allowed must now be denied by the pause, and by nothing else.
    row = one(conn, "SELECT * FROM ai_containments WHERE id = :i", i=r["id"]) or {}
    probes = _probes(conn, tenant_id, {**row, "applied_at": now}, now)
    p = probes["permitted"]
    confirmed = None if p is None else (p["evaluated_now"] == EFFECT_OUTCOME[r["action"]] and p["reason_now"] == EFFECT_REASON[r["action"]])
    standing = r["action"] == "route_to_manual_review" and p is not None and p["reason_now"] == "approved_after_review"
    if standing:
        confirmed = None                           # that request holds an approval a person gave: it is released once, as intended
    for left_alone in (probes.get("other_delegation"), probes.get("other_tool")):
        if confirmed and left_alone is not None and left_alone["evaluated_now"] != left_alone["decided_then"]:
            confirmed = False                      # a narrow containment that changed a request outside its target is not this action
    check = {**probes, "effect_confirmed": confirmed,
             "note": "No earlier allowed request exists to test the containment with." if p is None else
                     "The request used for the check holds an approval of a person, so it could not show the effect." if standing else None}
    one(conn, "UPDATE ai_containments SET applied_check = CAST(:c AS jsonb) WHERE id = :i RETURNING id", c=jdump(check), i=r["id"])
    if confirmed is False:
        raise ContainmentError(500, "effect_not_confirmed", "The containment did not have its effect; nothing was applied.")   # rolls the step back
    return {**out, "applied_check": check}


def release(conn: Connection, tenant_id: str, actor_id: str, containment_id: str, expected_version: int,
            now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    r = _locked(conn, containment_id, expected_version, "applied")
    ended = r["expires_at"] <= now
    return _step(conn, tenant_id, actor_id, r, "ai.containment.release",
                 "status = 'released', released_by = :u, released_at = :at, release_kind = :k, expires_at = LEAST(expires_at, :at)",
                 "closed after the lease ended" if ended else "released before the lease ended",
                 u=actor_id, at=r["expires_at"] if ended else now, k="lease_ended" if ended else "released")


def verify(conn: Connection, tenant_id: str, actor_id: str, containment_id: str, expected_version: int,
           now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    r = _locked(conn, containment_id, expected_version, "released", "verification_failed")
    if str(r["applied_by"]) == str(actor_id):
        raise ContainmentError(403, "own_action", "The person who applied a containment cannot verify its result.")
    probes = _probes(conn, tenant_id, r, now)
    ok, no = probes["permitted"], probes["prohibited"]
    word = WORD[r["action"]]
    if ok is None or no is None:
        verdict, why = "insufficient", (f"No request was allowed before the {word}, so nothing shows that permitted work is "
                                        "possible again." if ok is None else "The denied request of the alert could not be found.")
    elif ok["evaluated_now"] == "ALLOW" and no["evaluated_now"] == "DENY":
        verdict, why = "verified", f"The request allowed before the {word} would be allowed again, and the denied request stays denied."
    else:
        verdict = "failed"
        why = (f"The request allowed before the {word} is not allowed now ({ok['reason_now']})." if ok["evaluated_now"] != "ALLOW"
               else "The request that was denied would no longer be denied.")
    record = {**probes, "verdict": verdict, "why": why,
              "does_not_show": "That the agent itself works, or that anything outside this application changed or was restored."}
    status = {"verified": "verified", "failed": "verification_failed", "insufficient": r["status"]}[verdict]
    return _step(conn, tenant_id, actor_id, r, "ai.containment.verify",
                 "status = :s, verification = CAST(:v AS jsonb), verified_by = :u, verified_at = :now", f"verification {verdict}",
                 decision="allow" if verdict == "verified" else "deny", s=status, v=jdump(record), u=actor_id, now=now)
