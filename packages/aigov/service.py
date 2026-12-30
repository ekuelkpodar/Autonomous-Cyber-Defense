"""AI governance service: trusted fact lookup, recorded decisions, reviews, budgets and the local demo tool.

Three things are kept apart on purpose:
- the analyst assistant (``packages/agents``) explains records and has no tools;
- ``evaluate`` here decides a proposed action from facts this server looked up (``decide.py`` is pure);
- ``_fixture_tool`` is the only thing that "acts", and all it can do is insert a row in this database.

Modes: OBSERVE records imported events and evaluates nothing. SHADOW evaluates and records what would
happen; it consumes no budget and runs no tool. LOCAL_ENFORCE additionally reserves budget and runs the
in-process fixture tool on ALLOW. No mode reaches anything outside this process and its database.
"""
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import ValidationError
from sqlalchemy import Connection
from sqlalchemy.exc import OperationalError

from packages.aigov import decide as D
from packages.aigov import observed
from packages.aigov.contracts import AiEventIn, AiInventoryImport, AiReviewDecision, ProposalIn
from packages.core import storable, telemetry
from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows, scalar
from packages.core.hashing import sha256_json
from packages.core.outbox import enqueue_projection

DECISION_TTL = timedelta(minutes=5)
REVIEW_TTL = timedelta(hours=4)
HEARTBEAT_STALE = timedelta(minutes=15)
MAX_TIMELINE = 500

# Decision reason -> (rule id, version, severity, title). Alerts come from recorded decisions, never from text.
ALERT_RULES: dict[str, tuple[str, str, str, str]] = {
    "restricted_data_to_unapproved_destination": (
        "ai-04-restricted-data-unapproved-destination", "1", "high",
        "AI agent proposed sending restricted data to an unapproved destination"),
    "action_outside_delegation": ("ai-02-tool-outside-delegated-task", "1", "medium",
                                  "AI agent requested an action outside its delegated task"),
    "tool_outside_delegation": ("ai-02-tool-outside-delegated-task", "1", "medium",
                                "AI agent requested a tool outside its delegated task"),
    "task_outside_delegation": ("ai-02-tool-outside-delegated-task", "1", "medium",
                                "AI agent requested an action for a task it was not delegated"),
}
WORDING = {("SHADOW", "ALLOW"): "would allow", ("SHADOW", "DENY"): "would deny", ("SHADOW", "REQUIRE_REVIEW"): "would require review",
           ("LOCAL_ENFORCE", "ALLOW"): "allowed locally", ("LOCAL_ENFORCE", "DENY"): "denied locally",
           ("LOCAL_ENFORCE", "REQUIRE_REVIEW"): "held for review locally"}
# What the in-process demo tool does per action. Each is a row in ai_fixture_effects and nothing else.
FIXTURE_TOOLS: dict[str, tuple[str, str]] = {
    "load.read": ("record_read", "Read one synthetic load record inside the application."),
    "draft.store": ("draft_stored", "Stored a draft in the demo memory table. It was not sent."),
    "message.send": ("message_held_in_demo_outbox", "Wrote the message to the demo outbox table. Nothing left the application."),
}


class AiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class AiUnavailable(Exception):
    """The facts could not be read. Not a deny: nothing was evaluated, and nothing may run."""


# ---- inventory -----------------------------------------------------------------------------------
def import_inventory(conn: Connection, tenant_id: str, actor_id: str | None, data: AiInventoryImport) -> dict[str, Any]:
    """Upsert agents, tools, resources, destinations and delegations. An entry that names something this
    tenant does not have is rejected with a reason; it is never guessed or created."""
    out: dict[str, Any] = {k: 0 for k in ("agents", "tools", "resources", "destinations", "delegations")}
    rejected: list[dict[str, str]] = []
    label = data.data_label
    for a in data.agents:
        asset = scalar(conn, "SELECT id FROM assets WHERE external_id = :e", e=a.asset_external_id)
        ident = scalar(conn, "SELECT id FROM identities WHERE external_id = :e", e=a.identity_external_id) if a.identity_external_id else None
        if asset is None or (a.identity_external_id and ident is None):
            rejected.append({"kind": "agent", "ref": a.external_id, "reason": "unknown_asset" if asset is None else "unknown_identity"})
            continue
        execute(conn, """INSERT INTO ai_agents (tenant_id, external_id, name, owner, purpose, environment, status, approval_state,
                           asset_id, identity_id, model_provider, model_name, model_version, data_label)
                         VALUES (:t, :e, :n, :o, :p, :env, :s, :ap, :a, :i, :mp, :mn, :mv, :l)
                         ON CONFLICT (tenant_id, external_id) DO UPDATE SET name = EXCLUDED.name, owner = EXCLUDED.owner,
                           purpose = EXCLUDED.purpose, environment = EXCLUDED.environment, status = EXCLUDED.status,
                           approval_state = EXCLUDED.approval_state, asset_id = EXCLUDED.asset_id, identity_id = EXCLUDED.identity_id,
                           model_provider = EXCLUDED.model_provider, model_name = EXCLUDED.model_name,
                           model_version = EXCLUDED.model_version, data_label = EXCLUDED.data_label,
                           updated_at = now(), version = ai_agents.version + 1""",
                t=tenant_id, e=a.external_id, n=a.name, o=a.owner, p=a.purpose, env=a.environment, s=a.status,
                ap=a.approval_state, a=asset, i=ident, mp=a.model_provider, mn=a.model_name, mv=a.model_version, l=label)
        out["agents"] += 1
    for t in data.tools:
        execute(conn, """INSERT INTO ai_tools (tenant_id, external_id, tool_version, name, server_ref, manifest_sha256, actions, status, data_label)
                         VALUES (:t, :e, :v, :n, :sr, :m, CAST(:a AS jsonb), :s, :l)
                         ON CONFLICT (tenant_id, external_id, tool_version) DO UPDATE SET name = EXCLUDED.name,
                           server_ref = EXCLUDED.server_ref, manifest_sha256 = EXCLUDED.manifest_sha256, actions = EXCLUDED.actions,
                           status = EXCLUDED.status, data_label = EXCLUDED.data_label, updated_at = now(), version = ai_tools.version + 1""",
                t=tenant_id, e=t.external_id, v=t.tool_version, n=t.name, sr=t.server_ref, m=t.manifest_sha256,
                a=jdump(sorted(set(t.actions))), s=t.status, l=label)
        out["tools"] += 1
    for r in data.resources:
        execute(conn, """INSERT INTO ai_resources (tenant_id, external_id, name, kind, classification, data_label)
                         VALUES (:t, :e, :n, :k, :c, :l)
                         ON CONFLICT (tenant_id, external_id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind,
                           classification = EXCLUDED.classification, data_label = EXCLUDED.data_label,
                           updated_at = now(), version = ai_resources.version + 1""",
                t=tenant_id, e=r.external_id, n=r.name, k=r.kind, c=r.classification, l=label)
        out["resources"] += 1
    for d in data.destinations:
        was = one(conn, "SELECT status, max_classification FROM ai_destinations WHERE external_id = :e", e=d.external_id)
        execute(conn, """INSERT INTO ai_destinations (tenant_id, external_id, name, kind, status, max_classification, data_label)
                         VALUES (:t, :e, :n, :k, :s, :m, :l)
                         ON CONFLICT (tenant_id, external_id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind,
                           status = EXCLUDED.status, max_classification = EXCLUDED.max_classification,
                           data_label = EXCLUDED.data_label, updated_at = now(), version = ai_destinations.version + 1""",
                t=tenant_id, e=d.external_id, n=d.name, k=d.kind, s=d.status, m=d.max_classification, l=label)
        if was is None or (was["status"], was["max_classification"]) != (d.status, d.max_classification):
            # History for rules that judge an event against the state that stood at its time. Dated by this server.
            execute(conn, """INSERT INTO ai_destination_revisions (tenant_id, destination_id, external_id, status, max_classification, changed_by)
                             SELECT :t, id, external_id, status, max_classification, :u FROM ai_destinations WHERE external_id = :e""",
                    t=tenant_id, e=d.external_id, u=actor_id)
        out["destinations"] += 1
    for g in data.delegations:                       # parents before children: the list order is the caller's
        agent = scalar(conn, "SELECT id FROM ai_agents WHERE external_id = :e", e=g.agent)
        parent = scalar(conn, "SELECT id FROM ai_delegations WHERE external_id = :e", e=g.parent) if g.parent else None
        ident = (scalar(conn, "SELECT id FROM identities WHERE external_id = :e", e=g.delegator_identity_external_id)
                 if g.delegator_identity_external_id else None)
        reason = ("unknown_agent" if agent is None else "unknown_parent" if g.parent and parent is None
                  else "unknown_identity" if g.delegator_identity_external_id and ident is None
                  else "expires_before_start" if g.expires_at <= g.starts_at else None)
        if reason:
            rejected.append({"kind": "delegation", "ref": g.external_id, "reason": reason})
            continue
        execute(conn, """INSERT INTO ai_delegations (tenant_id, external_id, agent_id, delegator_ref, delegator_identity_id, parent_id,
                           task_ref, purpose, allowed_actions, allowed_tools, resource_refs, destination_refs,
                           classification_ceiling, starts_at, expires_at, max_depth, budget_calls, max_calls_per_minute, data_label)
                         VALUES (:t, :e, :a, :dr, :di, :p, :task, :pu, CAST(:aa AS jsonb), CAST(:at AS jsonb), CAST(:rr AS jsonb),
                           CAST(:dd AS jsonb), :c, :s, :x, :md, :b, :rate, :l)
                         ON CONFLICT (tenant_id, external_id) DO UPDATE SET agent_id = EXCLUDED.agent_id,
                           delegator_ref = EXCLUDED.delegator_ref, delegator_identity_id = EXCLUDED.delegator_identity_id,
                           parent_id = EXCLUDED.parent_id, task_ref = EXCLUDED.task_ref, purpose = EXCLUDED.purpose,
                           allowed_actions = EXCLUDED.allowed_actions, allowed_tools = EXCLUDED.allowed_tools,
                           resource_refs = EXCLUDED.resource_refs, destination_refs = EXCLUDED.destination_refs,
                           classification_ceiling = EXCLUDED.classification_ceiling, starts_at = EXCLUDED.starts_at,
                           expires_at = EXCLUDED.expires_at, max_depth = EXCLUDED.max_depth,
                           budget_calls = GREATEST(EXCLUDED.budget_calls, ai_delegations.calls_used),
                           max_calls_per_minute = EXCLUDED.max_calls_per_minute,
                           data_label = EXCLUDED.data_label, updated_at = now(), version = ai_delegations.version + 1""",
                t=tenant_id, e=g.external_id, a=agent, dr=g.delegator_ref, di=ident, p=parent, task=g.task_ref, pu=g.purpose,
                aa=jdump(sorted(set(g.allowed_actions))), at=jdump(sorted(set(g.allowed_tools))),
                rr=jdump(sorted(set(g.resource_refs))), dd=jdump(sorted(set(g.destination_refs))),
                c=g.classification_ceiling, s=g.starts_at, x=g.expires_at, md=g.max_depth, b=g.budget_calls, rate=g.max_calls_per_minute, l=label)
        _delegation_revision(conn, tenant_id, g.external_id, actor_id)
        out["delegations"] += 1
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.inventory.import", object_type="ai_inventory",
          reason=f"{sum(out.values())} records, {len(rejected)} rejected", after=out)
    if sum(out.values()):
        enqueue_projection(conn, tenant_id)     # inventory belongs to the tenant as a whole: whole-tenant run
    return {**out, "rejected": rejected}


_TS = """to_char({c} AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')"""
# Limits and references only (no purpose text). The same shape as the backfill in migration 0026.
DELEGATION_STATE = f"""jsonb_build_object('agent', a.external_id, 'parent', p.external_id, 'task_ref', d.task_ref,
  'allowed_actions', d.allowed_actions, 'allowed_tools', d.allowed_tools, 'resource_refs', d.resource_refs,
  'destination_refs', d.destination_refs, 'classification_ceiling', d.classification_ceiling,
  'starts_at', {_TS.format(c='d.starts_at')}, 'expires_at', {_TS.format(c='d.expires_at')},
  'max_depth', d.max_depth, 'budget_calls', d.budget_calls, 'revoked', d.revoked_at IS NOT NULL)
  || CASE WHEN d.max_calls_per_minute IS NULL THEN '{{}}'::jsonb ELSE jsonb_build_object('max_calls_per_minute', d.max_calls_per_minute) END"""


def _delegation_revision(conn: Connection, tenant_id: str, external_id: str, actor_id: str | None) -> None:
    """Append the delegation's present limits to its history when they differ from the last recorded ones.
    Dated by this server. Earlier rows are never changed, so a past grant stays readable after it is replaced."""
    execute(conn, f"""
        INSERT INTO ai_delegation_revisions (tenant_id, delegation_id, external_id, change, state, changed_by)
        SELECT :t, d.id, d.external_id,
               CASE WHEN last.state IS NULL THEN 'recorded'
                    WHEN d.revoked_at IS NOT NULL AND NOT (last.state->>'revoked')::boolean THEN 'revoked' ELSE 'changed' END,
               now_state.state, CAST(:u AS uuid)
        FROM ai_delegations d JOIN ai_agents a ON a.id = d.agent_id LEFT JOIN ai_delegations p ON p.id = d.parent_id
        CROSS JOIN LATERAL (SELECT {DELEGATION_STATE} AS state) now_state
        LEFT JOIN LATERAL (SELECT r.state FROM ai_delegation_revisions r WHERE r.delegation_id = d.id
                           ORDER BY r.seq DESC LIMIT 1) last ON true
        WHERE d.external_id = :e AND now_state.state IS DISTINCT FROM last.state""", t=tenant_id, e=external_id, u=actor_id)


def delegation_history(conn: Connection, delegation_id: str) -> dict[str, Any] | None:
    items = rows(conn, """SELECT change, state, effective_from, changed_by FROM ai_delegation_revisions
                          WHERE delegation_id = CAST(:i AS uuid) ORDER BY seq LIMIT 500""", i=delegation_id)
    if not items:
        return None
    for prev, cur in zip([None, *items], items, strict=False):
        cur["changed_fields"] = [] if prev is None else sorted(k for k in cur["state"] if cur["state"][k] != prev["state"].get(k))
    return {"external_id": scalar(conn, "SELECT external_id FROM ai_delegations WHERE id = CAST(:i AS uuid)", i=delegation_id),
            "revisions": items,
            "note": "Dated by when the change was recorded here, not by when it was agreed elsewhere. Limits and references "
                    "only; the purpose text is not kept in history. Calls used are not part of a revision."}


def delegations_as_of(conn: Connection, at: datetime) -> list[dict[str, Any]]:
    """Each delegation's limits as last recorded at or before ``at``. Agents and tools are not versioned."""
    return rows(conn, """SELECT DISTINCT ON (delegation_id) external_id, state, effective_from
                         FROM ai_delegation_revisions WHERE effective_from <= :at
                         ORDER BY delegation_id, seq DESC LIMIT 5000""", at=at)


def revoke_delegation(conn: Connection, tenant_id: str, actor_id: str, delegation_id: str) -> dict[str, Any]:
    row = one(conn, """UPDATE ai_delegations SET revoked_at = COALESCE(revoked_at, now()), updated_at = now(), version = version + 1
                       WHERE id = CAST(:i AS uuid) RETURNING id, external_id, revoked_at""", i=delegation_id)
    if row is None:
        raise AiError(404, "not_found", "Delegation not found.")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.delegation.revoke", object_type="ai_delegation",
          object_id=str(row["id"]), reason="revoked; takes effect on the next decision")
    _delegation_revision(conn, tenant_id, row["external_id"], actor_id)
    enqueue_projection(conn, tenant_id)
    return row


# ---- trusted fact lookup ---------------------------------------------------------------------------
def request_digest(tenant_id: str, p: ProposalIn) -> str:
    """What a decision and an approval are bound to. Any changed reference is a different request."""
    return sha256_json({"tenant_id": str(tenant_id), "request_id": p.request_id, "agent": p.agent_ref, "task": p.task_ref,
                        "delegation": p.delegation_ref, "tool": p.tool_ref, "tool_version": p.tool_version,
                        "manifest": p.manifest_sha256, "action": p.action, "resource": p.resource_ref,
                        "destination": p.destination_ref})


def _grant(row: dict[str, Any], agent_ref: str | None, parent: D.Grant | None) -> D.Grant:
    return D.Grant(ref=row["external_id"], agent_ref=agent_ref or "", task_ref=row["task_ref"],
                   allowed_actions=frozenset(row["allowed_actions"]), allowed_tools=frozenset(row["allowed_tools"]),
                   resource_refs=frozenset(row["resource_refs"]), destination_refs=frozenset(row["destination_refs"]),
                   classification_ceiling=row["classification_ceiling"], starts_at=row["starts_at"], expires_at=row["expires_at"],
                   revoked_at=row["revoked_at"], max_depth=row["max_depth"], budget_calls=row["budget_calls"],
                   calls_used=row["calls_used"], parent=parent, max_calls_per_minute=row["max_calls_per_minute"])


def _resolve_grant(conn: Connection, ref: str | None) -> tuple[D.Grant | None, bool, list[str]]:
    """The grant with its parents resolved, whether the chain loops, and the ids of every link (child first)."""
    if not ref:
        return None, False, []
    sql = """SELECT g.*, a.external_id AS agent_ref FROM ai_delegations g JOIN ai_agents a ON a.id = g.agent_id WHERE g.{col} = :v"""
    first = one(conn, sql.format(col="external_id"), v=ref)
    if first is None:
        return None, False, []
    links, seen, row = [first], {first["id"]}, first
    while row["parent_id"] is not None and len(links) <= D.MAX_CHAIN:
        row = one(conn, sql.format(col="id"), v=row["parent_id"])
        if row is None:
            break
        if row["id"] in seen:
            return _grant(first, first["agent_ref"], None), True, [str(x["id"]) for x in links]
        seen.add(row["id"])
        links.append(row)
    grant: D.Grant | None = None
    for r in reversed(links):
        grant = _grant(r, first["agent_ref"], grant)
    return grant, False, [str(x["id"]) for x in links]


def resolve(conn: Connection, tenant_id: str, p: ProposalIn, now: datetime, lock: bool = False) -> tuple[D.Facts, dict[str, Any]]:
    """Look every reference up in this tenant's own records. Row-level security scopes each query.
    ``lock``: set by ``evaluate`` only. A delegation that states a rate is then locked before its recent requests are
    counted, so two requests at the same moment cannot both be the last one the rate allows."""
    agent = one(conn, "SELECT id, external_id, status, approval_state, model_version, asset_id FROM ai_agents WHERE external_id = :e",
                e=p.agent_ref)
    tool = one(conn, "SELECT external_id, tool_version, status, actions, manifest_sha256 FROM ai_tools WHERE external_id = :e AND tool_version = :v",
               e=p.tool_ref, v=p.tool_version)
    known = tool is not None or bool(scalar(conn, "SELECT 1 FROM ai_tools WHERE external_id = :e LIMIT 1", e=p.tool_ref))
    grant, cycle, link_ids = _resolve_grant(conn, p.delegation_ref)
    res = (one(conn, "SELECT external_id AS ref, classification FROM ai_resources WHERE external_id = :e", e=p.resource_ref)
           if p.resource_ref else None)
    dest = (one(conn, "SELECT external_id AS ref, status, max_classification FROM ai_destinations WHERE external_id = :e", e=p.destination_ref)
            if p.destination_ref else None)
    # An authorized containment of this agent that is applied and whose lease has not ended (packages/aigov/containment.py).
    # The lease is judged here, at the moment of the decision: no job has to end a pause.
    paused = bool(agent) and bool(scalar(conn, """SELECT 1 FROM ai_containments WHERE agent_id = :a AND action = 'pause_agent'
                                                  AND status = 'applied' AND expires_at > :now LIMIT 1""", a=agent["id"], now=now))
    # The same for a suspended delegation: the one the request names, or any grant it is derived from.
    suspended = bool(link_ids) and bool(scalar(conn, """SELECT 1 FROM ai_containments WHERE delegation_id = ANY(CAST(:ids AS uuid[]))
                                                        AND action = 'suspend_delegation' AND status = 'applied' AND expires_at > :now
                                                        LIMIT 1""", ids=link_ids, now=now))
    # And for one tool of this agent: the tool the request names, in any version.
    blocked = bool(agent) and bool(scalar(conn, """SELECT 1 FROM ai_containments WHERE agent_id = :a AND tool_ref = :tl
                                                   AND action = 'block_agent_tool' AND status = 'applied' AND expires_at > :now
                                                   LIMIT 1""", a=agent["id"], tl=p.tool_ref, now=now))
    # And the softer containment of the agent: its requests that would be allowed wait for a second person.
    held = bool(agent) and bool(scalar(conn, """SELECT 1 FROM ai_containments WHERE agent_id = :a AND action = 'route_to_manual_review'
                                                AND status = 'applied' AND expires_at > :now LIMIT 1""", a=agent["id"], now=now))
    # A rate, when the chain states one, is judged from this service's own allowed decisions of the last 60 seconds.
    recent = 0
    if grant is not None and not cycle and D.effective_grant(grant)["rate_per_minute"] is not None:
        if lock:
            scalar(conn, "SELECT 1 FROM ai_delegations WHERE external_id = :d FOR UPDATE", d=p.delegation_ref)
        # Other requests only, each once: a repeat of this request, or of an earlier one, is not a new call.
        recent = scalar(conn, """SELECT count(*) FROM (SELECT DISTINCT request_id FROM ai_decisions WHERE delegation_ref = :d
                                 AND outcome = 'ALLOW' AND decided_at > :since AND request_id <> :rid LIMIT 601) x""",
                        d=p.delegation_ref, since=now - timedelta(seconds=60), rid=p.request_id)
    digest = request_digest(tenant_id, p)
    performed = bool(scalar(conn, """SELECT 1 FROM ai_fixture_effects e JOIN ai_decisions d ON d.id = e.decision_id
                                     WHERE e.request_id = :r AND d.request_digest = :dg""", r=p.request_id, dg=digest))
    review = one(conn, """SELECT id FROM ai_reviews WHERE request_digest = :d AND policy_version = :pv AND status = 'approved'
                          AND expires_at > :now AND consumed_at IS NULL ORDER BY reviewed_at DESC LIMIT 1""",
                 d=digest, pv=D.AI_POLICY_VERSION, now=now)
    facts = D.Facts(now=now, action=p.action, task_ref=p.task_ref, agent=agent, reported_model_version=p.model_version,
                    tool=tool, tool_version_known=known, reported_manifest_sha256=p.manifest_sha256, grant=grant, grant_cycle=cycle,
                    resource=res, resource_requested=p.resource_ref is not None, destination=dest,
                    destination_requested=p.destination_ref is not None, approved_review=review is not None,
                    agent_paused=paused, delegation_suspended=suspended, tool_blocked=blocked, agent_held_for_review=held,
                    calls_last_minute=recent,
                    already_performed=performed)
    return facts, {"agent": agent, "digest": digest, "review_id": review["id"] if review else None, "grant_ids": link_ids}


# ---- evaluation ------------------------------------------------------------------------------------
def _reserve(conn: Connection, grant_ids: list[str]) -> bool:
    """One call from every grant in the chain, or none. The row lock makes the last unit go to one request."""
    with conn.begin_nested() as sp:
        for gid in grant_ids:
            if one(conn, """UPDATE ai_delegations SET calls_used = calls_used + 1, updated_at = now()
                            WHERE id = CAST(:i AS uuid) AND calls_used < budget_calls RETURNING id""", i=gid) is None:
                sp.rollback()
                return False
    return True


def _alert(conn: Connection, tenant_id: str, agent: dict[str, Any], p: ProposalIn, decision_id: str, reason: str, mode: str,
           facts: dict[str, Any]) -> str | None:
    rule = ALERT_RULES.get(reason)
    if rule is None or agent is None:
        return None
    rule_id, version, severity, title = rule
    key = sha256_json({"rule": rule_id, "agent": p.agent_ref, "run": p.run_id, "resource": p.resource_ref,
                       "destination": p.destination_ref, "action": p.action, "reason": reason})
    evidence = {"decision_ids": [decision_id], "policy_version": D.AI_POLICY_VERSION, "reason_code": reason, "mode": mode,
                "what_happened": WORDING[(mode, "DENY")], "agent_ref": p.agent_ref, "run_ref": p.run_id, "action": p.action,
                "resource_ref": p.resource_ref, "destination_ref": p.destination_ref, "trusted_facts": facts,
                "not_shown_by_this_alert": "That any data left the application, or who or what wrote the request."}
    reasons = [f"The proposed action was {WORDING[(mode, 'DENY')]} by policy {D.AI_POLICY_VERSION}: {reason}.",
               "Decided from the server's own records of classification, destination and delegation; no text was read."]
    existing = one(conn, "SELECT id, evidence FROM alerts WHERE dedup_key = :k", k=key)
    if existing:
        ids = list(dict.fromkeys([*existing["evidence"].get("decision_ids", []), decision_id]))[-50:]
        execute(conn, "UPDATE alerts SET evidence = CAST(:e AS jsonb), updated_at = now(), version = version + 1 WHERE id = :i",
                e=jdump({**evidence, "decision_ids": ids}), i=existing["id"])
        return str(existing["id"])
    alert_id = scalar(conn, """INSERT INTO alerts (tenant_id, rule_id, rule_version, dedup_key, severity, asset_id, title, reasons,
                                 evidence, window_start, window_end, provenance)
                               VALUES (:t, :r, :v, :k, :s, :a, :ti, CAST(:re AS jsonb), CAST(:ev AS jsonb), now(), now(), CAST(:p AS jsonb))
                               ON CONFLICT (tenant_id, dedup_key) DO NOTHING RETURNING id""",
                      t=tenant_id, r=rule_id, v=version, k=key, s=severity, a=agent["asset_id"], ti=title, re=jdump(reasons),
                      ev=jdump(evidence), p=jdump({"rule": f"{rule_id}@{version}", "source": "ai_decision", "inferred": False}))
    if alert_id is None:      # another request raised the same alert in this moment (it has committed by now): add to it
        return _alert(conn, tenant_id, agent, p, decision_id, reason, mode, facts)
    audit(conn, tenant_id=tenant_id, actor_id=None, action="alert.created", object_type="alert", object_id=str(alert_id),
          reason=f"rule {rule_id}@{version}", evidence_refs=[decision_id])
    return str(alert_id)


def _first_request(conn: Connection, agent_id: Any, p: ProposalIn) -> bool:
    """Whether no decision is stored yet for the agent and this tool version, or this destination, of the inventory.

    Asked before the decision is stored, and so before the alert row and the tenant's audit chain are locked: asked
    after, it ran inside that lock on every decision and held up the tenant's other requests. Two first requests at
    the same moment may both answer yes; the queue keeps one projection message."""
    # Only a pair the inventory holds can become an edge. A request that names something unknown changes nothing in the
    # graph, so it must not queue a projection: otherwise any new string from an agent would re-project the tenant.
    # One statement for both questions: this runs on every decision, and four round trips were measurable there.
    return bool(scalar(conn, """
        SELECT (EXISTS (SELECT 1 FROM ai_tools WHERE external_id = :t AND tool_version = :v)
                AND NOT EXISTS (SELECT 1 FROM ai_decisions
                                WHERE agent_id = :a AND tool_ref = :t AND tool_version = :v))
            OR (CAST(:d AS text) IS NOT NULL
                AND EXISTS (SELECT 1 FROM ai_destinations WHERE external_id = :d)
                AND NOT EXISTS (SELECT 1 FROM ai_decisions WHERE agent_id = :a AND destination_ref = :d))""",
                       a=agent_id, t=p.tool_ref, v=p.tool_version, d=p.destination_ref))


def evaluate(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, p: ProposalIn,
             now: datetime | None = None, machine_id: str | None = None, signature_sha256: str | None = None) -> dict[str, Any]:
    """Decide one proposed action and record the decision. In LOCAL_ENFORCE an ALLOW also runs the fixture tool,
    once per request, in the same transaction as the decision and its audit entry.

    ``machine_id`` and ``signature_sha256`` name the machine credential whose key signed the request, when no person
    sent it (``packages/aigov/machine.py``). They are recorded; the decision itself does not read them."""
    requester = actor_id or machine_id
    if mode not in ("SHADOW", "LOCAL_ENFORCE"):
        raise AiError(409, "gateway_observe_only", "The AI gateway is in OBSERVE mode: proposals are not evaluated. "
                      "Set ACIP_AI_GATEWAY_MODE to SHADOW or LOCAL_ENFORCE to evaluate them.")
    now = now or datetime.now(UTC)
    try:
        scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-request:{tenant_id}:{p.request_id}")
        facts, ctx = resolve(conn, tenant_id, p, now, lock=True)
    except OperationalError as e:
        telemetry.count("acip.policy.decisions", kind="ai_action", outcome="unavailable", rule="facts_unavailable")
        raise AiUnavailable from e
    # A request id names one request. The same id with other content is refused outright: answered as a repeat it would
    # be allowed without being charged, and an approval given for the first could release the second.
    if scalar(conn, "SELECT 1 FROM ai_decisions WHERE request_id = :r AND request_digest <> :d LIMIT 1", r=p.request_id, d=ctx["digest"]):
        telemetry.count("acip.policy.decisions", kind="ai_action", outcome="refused", rule="request_id_reused")
        raise AiError(409, "request_id_reused", "This request id was already used for a different request. Use a new id; nothing was decided.")
    out = D.decide(facts)
    outcome, codes = out.outcome, list(out.reason_codes)
    done = one(conn, "SELECT id, decision_id, kind, summary FROM ai_fixture_effects WHERE request_id = :r", r=p.request_id)
    effect = None
    if mode == "LOCAL_ENFORCE" and outcome == "ALLOW":
        if done is not None:
            codes.append("already_performed")                       # a retry: nothing runs twice, nothing is charged twice
        elif not _reserve(conn, ctx["grant_ids"]):
            outcome, codes = "DENY", ["budget_exhausted"]
    agent = ctx["agent"]
    first = bool(agent) and _first_request(conn, agent["id"], p)
    decision_id = str(uuid.uuid4())
    alert_id = _alert(conn, tenant_id, agent, p, decision_id, codes[0], mode, out.effective) if outcome == "DENY" else None
    execute(conn, """
        INSERT INTO ai_decisions (id, tenant_id, request_id, request_digest, run_ref, agent_id, agent_ref, tool_ref, tool_version, action,
            resource_ref, destination_ref, delegation_ref, task_ref, outcome, reason_codes, facts, obligations, policy_version,
            mode, decided_at, expires_at, review_id, requested_by, alert_id, machine_credential_id, request_signature_sha256)
        VALUES (:id, :t, :rid, :dg, :run, :aid, :ar, :tool, :tv, :act, :res, :dest, :dl, :task, :o, CAST(:rc AS jsonb), CAST(:f AS jsonb),
            CAST(:ob AS jsonb), :pv, :m, :now, :exp, :rev, :by, :al, :mc, :sig)""",
        mc=machine_id, sig=signature_sha256 if machine_id else None,
        id=decision_id, al=alert_id, t=tenant_id, rid=p.request_id, dg=ctx["digest"], run=p.run_id,
        aid=agent["id"] if agent else None, ar=p.agent_ref,
        tool=p.tool_ref, tv=p.tool_version, act=p.action, res=p.resource_ref, dest=p.destination_ref, dl=p.delegation_ref,
        task=p.task_ref, o=outcome, rc=jdump(codes), f=jdump(out.effective), ob=jdump(list(out.obligations)),
        pv=D.AI_POLICY_VERSION, m=mode, now=now, exp=now + DECISION_TTL, rev=ctx["review_id"], by=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=requester, action="ai.decision", object_type="ai_decision", object_id=decision_id,
          decision="allow" if outcome == "ALLOW" else "deny",
          reason=f"{outcome} {','.join(codes)} ({mode})" + ("; request signed with a registered machine key" if machine_id else ""),
          policy_version=D.AI_POLICY_VERSION, evidence_refs=list(p.evidence_refs))
    telemetry.count("acip.policy.decisions", kind="ai_action", outcome=outcome.lower(), rule=codes[0])
    if first:
        # The graph holds one "requested" edge per agent and tool version or destination. It changes only now, when a
        # pair is asked about for the first time; the decision above did not read the graph and does not wait for it.
        enqueue_projection(conn, tenant_id)
    review = None
    # A review asked for by a machine carries the credential's id as its requester. Any reviewer may decide it except
    # the person who registered that credential (decide_review); a person's own request cannot be decided by that person.
    if outcome == "REQUIRE_REVIEW" and requester:
        # The same request id asked again by the same requester while its review is still open waits on that review: a
        # retrying agent must not fill the queue. Another requester gets a review of their own, so that nobody decides
        # a request they asked themselves.
        review = one(conn, """SELECT v.id, v.status, v.expires_at, v.version FROM ai_reviews v JOIN ai_decisions d ON d.id = v.decision_id
                              WHERE v.request_digest = :dg AND v.status = 'pending' AND v.policy_version = :pv AND v.requested_by = :by
                                AND v.expires_at > :now AND d.request_id = :rid
                              ORDER BY v.created_at LIMIT 1""", dg=ctx["digest"], pv=D.AI_POLICY_VERSION, by=requester, now=now, rid=p.request_id)
    if outcome == "REQUIRE_REVIEW" and requester and review is None:
        review = one(conn, """INSERT INTO ai_reviews (tenant_id, decision_id, request_digest, policy_version, requested_by, expires_at)
                              VALUES (:t, :d, :dg, :pv, :by, :x) RETURNING id, status, expires_at, version""",
                     t=tenant_id, d=decision_id, dg=ctx["digest"], pv=D.AI_POLICY_VERSION, by=requester, x=now + REVIEW_TTL)
    if mode == "LOCAL_ENFORCE" and outcome == "ALLOW" and done is None:
        kind, summary = FIXTURE_TOOLS.get(p.action, ("no_fixture_tool", "No demo tool exists for this action; nothing was done."))
        effect = one(conn, """INSERT INTO ai_fixture_effects (tenant_id, decision_id, request_id, kind, summary, observed_at)
                              VALUES (:t, :d, :r, :k, :s, :now) RETURNING id, kind, summary, observed_at""",
                     t=tenant_id, d=decision_id, r=p.request_id, k=kind, s=summary, now=now)
        if ctx["review_id"]:                                         # an approval releases one request, once
            execute(conn, "UPDATE ai_reviews SET consumed_at = :now, updated_at = now(), version = version + 1 WHERE id = :i",
                    now=now, i=ctx["review_id"])
    return {"decision_id": decision_id, "outcome": outcome, "reason_codes": codes, "obligations": list(out.obligations),
            "policy_version": D.AI_POLICY_VERSION, "mode": mode, "what_happened": WORDING[(mode, outcome)],
            "decided_at": now, "expires_at": now + DECISION_TTL, "trusted_facts": out.effective,
            "review": review, "alert_id": alert_id,
            "local_effect": effect or (done if "already_performed" in codes else None),
            "external_effect": "none: this service cannot reach anything outside the application"}


def decide_review(conn: Connection, tenant_id: str, reviewer_id: str, review_id: str, body: AiReviewDecision) -> dict[str, Any]:
    """A second person approves or rejects one held request. Approval runs nothing: the agent must ask again,
    and that fresh decision re-checks every fact."""
    r = one(conn, "SELECT * FROM ai_reviews WHERE id = CAST(:i AS uuid) FOR UPDATE", i=review_id)
    if r is None:
        raise AiError(404, "not_found", "Review not found.")
    if str(r["requested_by"]) == str(reviewer_id):
        raise AiError(403, "self_review", "The person who submitted a request cannot review it.")
    # A runtime's request carries its credential as the requester. Whoever registered that key could have signed the
    # request themselves, so that person is not a second person for it.
    if scalar(conn, "SELECT 1 FROM machine_credentials WHERE id = :i AND created_by = CAST(:u AS uuid)", i=r["requested_by"], u=str(reviewer_id)):
        raise AiError(403, "self_review", "The person who registered the key that signed a request cannot review it.")
    if r["status"] != "pending":
        raise AiError(409, "already_decided", "This review was already decided.")
    if r["version"] != body.expected_version:
        raise AiError(409, "conflict", "The review changed since you loaded it. Reload and retry.")
    if r["expires_at"] <= datetime.now(UTC):
        raise AiError(409, "expired", "This review request has expired. The agent must ask again.")
    if r["policy_version"] != D.AI_POLICY_VERSION:
        raise AiError(409, "stale_policy", "The policy changed since this request was held. The agent must ask again.")
    status = "approved" if body.decision == "approve" else "rejected"
    row = one(conn, """UPDATE ai_reviews SET status = :s, reviewed_by = :u, reviewed_at = now(), comment = :c,
                         updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, u=reviewer_id, c=body.comment, i=r["id"])
    audit(conn, tenant_id=tenant_id, actor_id=reviewer_id, action=f"ai.review.{status}", object_type="ai_review",
          object_id=str(r["id"]), decision="allow" if status == "approved" else "deny", policy_version=D.AI_POLICY_VERSION,
          reason="releases one identical request once; runs nothing by itself", evidence_refs=[str(r["decision_id"])])
    return row


# ---- runtime events --------------------------------------------------------------------------------
def import_events(conn: Connection, tenant_id: str, collector_id: str | None, raw_events: list[dict],
                  batch_id: str | None = None, machine_id: str | None = None) -> dict[str, Any]:
    """Validate and store events one by one. Identical replays are duplicates; the same id with different
    content is quarantined and audited. A malformed record is quarantined with a safe reason, not its content.

    ``collector_id`` is the signed-in person who imported the batch. For a signed batch from a machine credential it is
    empty, ``batch_id`` names the batch and ``machine_id`` the credential, which is then the actor of the audit entries."""
    actor = collector_id or machine_id
    counts = {"accepted": 0, "duplicates": 0, "conflicts": 0, "quarantined": 0}
    seen: dict[str, datetime] = {}  # agent reference -> latest time among the events stored in this call
    results: list[dict[str, Any]] = []  # stored reports of a result at a destination, for rule AI-01
    # Stored in sets since the owner decision of 2026-12-29: one read of what is already stored, one insert for the new
    # events and one statement for their runs, instead of five round trips per event. The outcome is the one the
    # event-by-event path gave (a test compares them): the batch is still judged in its own order.
    parsed: list[tuple[AiEventIn, dict[str, Any], str]] = []
    for raw in raw_events:
        try:
            e = AiEventIn.model_validate(raw)
        except ValidationError as err:
            safe = {"event_id": _storable(str(raw.get("event_id"))[:200]) if isinstance(raw, dict) else None,
                    "fields": sorted({_storable(".".join(str(x) for x in i["loc"])[:100]) for i in err.errors()})[:20]}
            _quarantine(conn, tenant_id, "invalid_ai_event", safe)
            counts["quarantined"] += 1
            continue
        body = e.model_dump(mode="json", exclude={"schema_version", "event_id", "source_id", "event_type", "occurred_at"}, exclude_none=True)
        parsed.append((e, body, sha256_json({"type": e.event_type, "at": e.occurred_at.astimezone(UTC).isoformat(), "body": body})))
    known = {(r["source_id"], r["event_id"]): r["content_sha256"] for r in rows(conn, """
        SELECT e.source_id, e.event_id, e.content_sha256 FROM ai_events e
        JOIN jsonb_to_recordset(CAST(:ids AS jsonb)) AS x(s text, e text) ON x.s = e.source_id AND x.e = e.event_id""",
        ids=jdump([{"s": e.source_id, "e": e.event_id} for e, _, _ in parsed]))} if parsed else {}
    new: list[dict[str, Any]] = []
    runs: dict[str, list[AiEventIn]] = {}
    for e, body, digest in parsed:
        existing = known.get((e.source_id, e.event_id))
        if existing is not None:               # stored before, or earlier in this batch
            if existing == digest:
                counts["duplicates"] += 1
            else:
                counts["conflicts"] += 1
                _quarantine(conn, tenant_id, "conflicting_ai_event", {"event_id": e.event_id, "source_id": e.source_id, "content_sha256": digest})
                audit(conn, tenant_id=tenant_id, actor_id=actor, action="ai.event.conflict", object_type="ai_event",
                      object_id=e.event_id, decision="deny", reason="same source and event id, different content; the first is kept")
            continue
        known[(e.source_id, e.event_id)] = digest
        new.append({"n": len(new), "s": e.source_id, "e": e.event_id, "sv": e.schema_version, "ty": e.event_type, "at": e.occurred_at.isoformat(),
                    "run": e.run_id, "tr": e.trace_id, "rq": e.request_id, "ag": e.agent_ref, "b": body, "h": digest})
        counts["accepted"] += 1
        if e.event_type == "tool.result_observed" and e.agent_ref and e.destination_ref:
            results.append({"source_id": e.source_id, "event_id": e.event_id, "agent_ref": e.agent_ref,
                            "destination_ref": e.destination_ref, "run_ref": e.run_id, "occurred_at": e.occurred_at})
        if e.run_id:
            runs.setdefault(e.run_id, []).append(e)
        if e.agent_ref:
            seen[e.agent_ref] = max(seen.get(e.agent_ref, e.occurred_at), e.occurred_at)
    if new:
        execute(conn, """INSERT INTO ai_events (tenant_id, source_id, event_id, schema_version, event_type, occurred_at, run_ref,
                           trace_id, request_id, agent_ref, body, content_sha256, collector_id, batch_id)
                         SELECT :t, x.s, x.e, x.sv, x.ty, x.at, x.run, x.tr, x.rq, x.ag, x.b, x.h, :c, :bt
                         FROM jsonb_to_recordset(CAST(:items AS jsonb)) AS x(n integer, s text, e text, sv text, ty text, at timestamptz,
                           run text, tr text, rq text, ag text, b jsonb, h text) ORDER BY x.n""",
                t=tenant_id, c=collector_id, bt=batch_id, items=jdump(new))
    _touch_runs(conn, tenant_id, runs)
    # One update per agent, at the end and in a fixed order. Done per event it held the agent's row from the first event
    # to the commit, so collectors reporting for one agent waited for each other's whole batch (measured: 340 events
    # per second with four collectors instead of 2,000).
    for ref in sorted(seen):
        execute(conn, "UPDATE ai_agents SET last_seen_at = GREATEST(COALESCE(last_seen_at, :at), :at) WHERE external_id = :a",
                at=seen[ref], a=ref)
    # AI-01 (alerting since the owner decision of 2026-12-29): judged here, once, for the events just stored.
    alerts = observed.raise_alerts(conn, tenant_id, results)
    for k, v in counts.items():
        if v:
            telemetry.count("acip.import.records", v, kind="ai_events", outcome=k)
    audit(conn, tenant_id=tenant_id, actor_id=actor, action="ai.events.import_signed" if batch_id else "ai.events.import",
          object_type="ai_event_batch", object_id=batch_id,
          reason=("signed with a registered machine key; " if batch_id else "") + ", ".join(f"{k}={v}" for k, v in counts.items()),
          after={**counts, "alerts_created": alerts})
    return counts


def _storable(text: str) -> str:
    """Text PostgreSQL can hold in a jsonb value: without NUL, and with any half of a surrogate pair replaced."""
    return storable.text(text)


def _quarantine(conn: Connection, tenant_id: str, kind: str, safe: dict[str, Any]) -> None:
    h = sha256_json(safe)
    if scalar(conn, "SELECT 1 FROM quarantine WHERE kind = :k AND raw_sha256 = :h AND NOT resolved", k=kind, h=h):
        return
    execute(conn, "INSERT INTO quarantine (tenant_id, kind, reason, raw, raw_sha256) VALUES (:t, :k, :r, CAST(:raw AS jsonb), :h)",
            t=tenant_id, k=kind, r="AI event rejected; only identifiers and field names are kept, not the record", raw=jdump(safe), h=h)


def fold_run(events: list[AiEventIn], agent_ids: dict[str, Any]) -> dict[str, Any]:
    """What a run's events of one batch, taken in the batch's order, add to the run: the values one statement must
    carry to leave the row as one statement per event did. First report wins for what identifies the run, the last
    reported start and end win, and the row's version rises by one per event."""
    def first(values: list[Any]) -> Any:
        return next((v for v in values if v is not None), None)

    def last(values: list[Any]) -> Any:
        return next((v for v in reversed(values) if v is not None), None)

    started = last([e.occurred_at if e.event_type == "run.started" else None for e in events])
    ended = last([e.occurred_at if e.event_type == "run.ended" else None for e in events])
    return {"r": events[0].run_id, "tr": first([e.trace_id for e in events]),
            "a": first([agent_ids.get(e.agent_ref) if e.agent_ref else None for e in events]),
            "ar": next((e.agent_ref for e in events if e.agent_ref and e.agent_ref != "unknown"), "unknown"),
            "task": first([e.task_ref for e in events]), "dl": first([e.delegation_ref for e in events]),
            "pr": first([e.parent_run_id for e in events]), "st": started.isoformat() if started else None,
            "en": ended.isoformat() if ended else None, "s": "ended" if ended else "open", "n": len(events)}


def _touch_runs(conn: Connection, tenant_id: str, runs: dict[str, list[AiEventIn]]) -> None:
    """A run exists as soon as any of its events arrives; what was not reported stays empty, not guessed. One statement
    for all runs of a batch, in a fixed order, so two imports that touch the same runs lock them alike."""
    if not runs:
        return
    refs = sorted({e.agent_ref for evs in runs.values() for e in evs if e.agent_ref})
    agent_ids = {a["external_id"]: str(a["id"]) for a in rows(conn, "SELECT external_id, id FROM ai_agents WHERE external_id = ANY(:r)", r=refs)}
    execute(conn, """INSERT INTO ai_runs (tenant_id, external_id, trace_id, agent_id, agent_ref, task_ref, delegation_ref, parent_run_ref,
                       started_at, ended_at, status, version)
                     SELECT :t, x.r, x.tr, x.a, x.ar, x.task, x.dl, x.pr, x.st, x.en, x.s, x.n
                     FROM jsonb_to_recordset(CAST(:items AS jsonb)) AS x(r text, tr text, a uuid, ar text, task text, dl text, pr text,
                       st timestamptz, en timestamptz, s text, n integer) ORDER BY x.r
                     ON CONFLICT (tenant_id, external_id) DO UPDATE SET
                       trace_id = COALESCE(ai_runs.trace_id, EXCLUDED.trace_id), agent_id = COALESCE(ai_runs.agent_id, EXCLUDED.agent_id),
                       agent_ref = CASE WHEN ai_runs.agent_ref = 'unknown' THEN EXCLUDED.agent_ref ELSE ai_runs.agent_ref END,
                       task_ref = COALESCE(ai_runs.task_ref, EXCLUDED.task_ref),
                       delegation_ref = COALESCE(ai_runs.delegation_ref, EXCLUDED.delegation_ref),
                       parent_run_ref = COALESCE(ai_runs.parent_run_ref, EXCLUDED.parent_run_ref),
                       started_at = COALESCE(EXCLUDED.started_at, ai_runs.started_at), ended_at = COALESCE(EXCLUDED.ended_at, ai_runs.ended_at),
                       status = CASE WHEN EXCLUDED.status = 'ended' OR ai_runs.status = 'ended' THEN 'ended' ELSE 'open' END,
                       updated_at = now(), version = ai_runs.version + EXCLUDED.version""",
            t=tenant_id, items=jdump([fold_run(runs[r], agent_ids) for r in sorted(runs)]))


# ---- reading ---------------------------------------------------------------------------------------
def run_view(conn: Connection, run_ref_or_id: str) -> dict[str, Any] | None:
    """One run with its timeline: what was reported, what was decided here, what the demo tool did, and what is missing."""
    run = one(conn, "SELECT * FROM ai_runs WHERE external_id = :r OR id::text = :r", r=run_ref_or_id)
    if run is None:
        return None
    ref = run["external_id"]
    events = rows(conn, """SELECT id, source_id, event_id, event_type, occurred_at, ingested_at, request_id, body FROM ai_events
                           WHERE run_ref = :r ORDER BY occurred_at, event_id LIMIT :n""", r=ref, n=MAX_TIMELINE)
    decisions = rows(conn, """SELECT d.*, e.kind AS effect_kind, e.summary AS effect_summary, e.observed_at AS effect_at
                              FROM ai_decisions d LEFT JOIN ai_fixture_effects e ON e.decision_id = d.id
                              WHERE d.run_ref = :r ORDER BY d.decided_at, d.id LIMIT :n""", r=ref, n=MAX_TIMELINE)
    reviews = rows(conn, """SELECT r.id, r.decision_id, r.status, r.requested_by, r.reviewed_by, r.reviewed_at, r.expires_at, r.consumed_at, r.version
                            FROM ai_reviews r JOIN ai_decisions d ON d.id = r.decision_id WHERE d.run_ref = :r ORDER BY r.created_at""", r=ref)
    timeline: list[dict[str, Any]] = []
    for e in events:
        b = e["body"]
        kind = "observed" if e["event_type"] in ("tool.result_observed", "usage.recorded") else "reported"
        timeline.append({"at": e["occurred_at"], "kind": kind, "what": e["event_type"], "source": e["source_id"],
                         "ref": e["event_id"], "request_id": e["request_id"],
                         "detail": {k: b[k] for k in ("action", "tool_ref", "resource_ref", "destination_ref", "document_ref", "trust_label",
                                                      "content_flags", "reported_outcome", "model_version") if k in b},
                         "status_text": "reported by a collector, not verified here" if kind == "reported"
                                        else "observed, as reported by the source"})
    for d in decisions:
        timeline.append({"at": d["decided_at"], "kind": "decided", "what": WORDING[(d["mode"], d["outcome"])], "source": "authorization service",
                         "ref": str(d["id"]), "request_id": d["request_id"],
                         "detail": {"action": d["action"], "tool_ref": d["tool_ref"], "resource_ref": d["resource_ref"],
                                    "destination_ref": d["destination_ref"], "reason_codes": d["reason_codes"],
                                    "policy_version": d["policy_version"], "alert_id": d["alert_id"]},
                         "status_text": f"decided by policy {d['policy_version']} in {d['mode']} mode"})
        if d["effect_kind"]:
            timeline.append({"at": d["effect_at"], "kind": "local_effect", "what": d["effect_kind"], "source": "in-process demo tool",
                             "ref": str(d["id"]), "request_id": d["request_id"], "detail": {"summary": d["effect_summary"]},
                             "status_text": "done inside this application only"})
    for r in reviews:
        if r["reviewed_at"]:
            timeline.append({"at": r["reviewed_at"], "kind": "reviewed", "what": r["status"], "source": "second person",
                             "ref": str(r["id"]), "request_id": None, "detail": {"decision_id": str(r["decision_id"])},
                             "status_text": "a review releases one identical request once; it runs nothing"})
    # Stable by time: at one instant a report comes before the decision about it, and a demo-tool row follows its decision.
    order = {id(t): i for i, t in enumerate(timeline)}
    timeline.sort(key=lambda t: (t["at"], order[id(t)]))
    return {"run": run, "timeline": timeline, "decisions": decisions, "reviews": reviews, "gaps": _gaps(run, events, decisions),
            "truncated": len(events) >= MAX_TIMELINE or len(decisions) >= MAX_TIMELINE}


def _gaps(run: dict[str, Any], events: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What the record does not show. A gap is stated; it is never filled in."""
    gaps: list[dict[str, str]] = []
    types = {e["event_type"] for e in events}
    if "run.started" not in types:
        gaps.append({"code": "no_run_start", "text": "No run.started event was received: when and how this run began is not known."})
    if run["status"] != "ended":
        gaps.append({"code": "no_run_end", "text": "No run.ended event was received: the run may still be going or its end was not reported."})
    if run["agent_id"] is None:
        gaps.append({"code": "agent_not_in_inventory", "text": "The agent named by these events is not in this tenant's AI inventory."})
    decided = {d["request_id"] for d in decisions}
    observed = {e["request_id"] for e in events if e["event_type"] == "tool.result_observed" and e["request_id"]}
    for e in events:
        if e["event_type"] == "tool.requested" and e["request_id"] and e["request_id"] not in decided:
            gaps.append({"code": "request_without_decision",
                         "text": f"Request {e['request_id']} was reported but no decision was recorded here for it."})
    for d in decisions:
        if d["outcome"] == "ALLOW" and d["request_id"] not in observed:
            gaps.append({"code": "result_not_observed",
                         "text": f"Request {d['request_id']} was {WORDING[(d['mode'], 'ALLOW')]}, but no sensor reported its result: "
                                 "the outcome is unknown."})
        if d["outcome"] == "DENY" and d["request_id"] in observed:
            gaps.append({"code": "observed_after_deny",
                         "text": f"Request {d['request_id']} was {WORDING[(d['mode'], 'DENY')]}, and a source later reported a result for it. "
                                 "The two records are separate: neither shows that data was or was not disclosed."})
    return gaps


SOURCE_WINDOW = 5_000      # newest events of one source that its counts and its longest delay are taken from
MAX_SOURCES = 200          # collectors listed


_SOURCES = """
    WITH RECURSIVE s AS (
      (SELECT source_id FROM ai_events ORDER BY source_id LIMIT 1)
      UNION ALL
      SELECT (SELECT e.source_id FROM ai_events e WHERE e.source_id > s.source_id ORDER BY e.source_id LIMIT 1) FROM s
      WHERE s.source_id IS NOT NULL)
    SELECT source_id FROM s WHERE source_id IS NOT NULL ORDER BY source_id LIMIT :n"""


def source_heartbeats(conn: Connection) -> list[dict[str, Any]]:
    """Every source that has sent an AI event (at most MAX_SOURCES) with its last heartbeat, read through indexes."""
    return [{"source_id": n["source_id"],
             "hb": scalar(conn, """SELECT e.occurred_at FROM ai_events e WHERE e.source_id = :s AND e.event_type = 'sensor.heartbeat'
                                   ORDER BY e.occurred_at DESC LIMIT 1""", s=n["source_id"])} for n in rows(conn, _SOURCES, n=MAX_SOURCES)]


def coverage(conn: Connection, now: datetime | None = None) -> dict[str, Any]:
    """Which collectors report, how fresh they are, and what cannot be said because of that."""
    now = now or datetime.now(UTC)
    # Bounded: the sources are stepped through an index, the last event and last heartbeat of each are read from an
    # index, and the counts and the delay cover the newest SOURCE_WINDOW events of each source (by event time). A
    # whole-table aggregate here took over a second at a million events. One small statement per source (at most
    # MAX_SOURCES) rather than one large one: the planner priced the joined form high enough to compile it, which
    # cost more than running it.
    names = rows(conn, _SOURCES, n=MAX_SOURCES)
    sources = [one(conn, """
        SELECT CAST(:s AS text) AS source_id, w.events, w.signed_events, w.last_event_at,
               (SELECT e.occurred_at FROM ai_events e WHERE e.source_id = :s AND e.event_type = 'sensor.heartbeat'
                ORDER BY e.occurred_at DESC LIMIT 1) AS last_heartbeat_at, w.last_ingested_at, w.max_lag_seconds
        FROM (SELECT count(*) AS events, count(batch_id) AS signed_events, max(occurred_at) AS last_event_at, max(ingested_at) AS last_ingested_at,
                     max(EXTRACT(EPOCH FROM (ingested_at - occurred_at))) AS max_lag_seconds
              FROM (SELECT e.batch_id, e.ingested_at, e.occurred_at FROM ai_events e WHERE e.source_id = :s
                    ORDER BY e.occurred_at DESC LIMIT :w1) x) w""", s=n["source_id"], w1=SOURCE_WINDOW + 1) for n in names]
    for s in sources:
        # More than the window: the counts are of the newest SOURCE_WINDOW events, and say so.
        s["events_window_reached"] = s["events"] > SOURCE_WINDOW
        if s["events_window_reached"]:
            s["events"] = SOURCE_WINDOW
            s["signed_events"] = min(s["signed_events"], SOURCE_WINDOW)
        hb = s["last_heartbeat_at"]
        s["state"] = "no_heartbeat" if hb is None else "stale" if now - hb > HEARTBEAT_STALE else "reporting"
        s["max_lag_seconds"] = round(float(s["max_lag_seconds"]), 1) if s["max_lag_seconds"] is not None else None
    agents = one(conn, """SELECT count(*) AS total, count(*) FILTER (WHERE last_seen_at IS NOT NULL) AS seen FROM ai_agents""") or {}
    return {"sources": sources, "agents_in_inventory": agents.get("total", 0), "agents_with_events": agents.get("seen", 0),
            "quarantined_ai_events": scalar(conn, "SELECT count(*) FROM quarantine WHERE kind IN ('invalid_ai_event','conflicting_ai_event') "
                                                  "AND NOT resolved"),
            "heartbeat_stale_after_minutes": int(HEARTBEAT_STALE.total_seconds() // 60), "source_window": SOURCE_WINDOW,
            "source_window_means": f"Counts and the longest delay cover the newest {SOURCE_WINDOW} events of each source, by event time. "
                                   "The last event and the last heartbeat are of all stored events.",
            "note": "Coverage is what the configured collectors sent. An agent or tool that sends nothing here is not seen, "
                    "and a quiet source is a gap, not a clean result."}
