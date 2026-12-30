"""What-if over the declared AI inventory: which recorded tasks would lose every usable delegation.

Read-only and deterministic. A snapshot is the tenant's declared AI inventory at one moment (identifiers, states
and limits; no purpose text, event, decision or document). A scenario removes one thing from that snapshot and
the same rules are applied to both, so baseline and scenario always rest on identical input.

What this is not: a prediction, a measurement or a risk figure. It has no probabilities and draws no random
numbers. It knows nothing about network reachability, about what an agent actually does, or about how long a
recovery takes; each of those is reported as unknown. A result changes no agent, delegation, alert, score or plan.

Orientation, stated once: a delegation rests on (a) its agent, (b) that agent's identity when the inventory names
one, (c) its delegator identity when the record names one, and (d) the delegation it narrows. Losing any of them
makes it unusable. A task is met while at least one delegation recorded for it is usable.
"""
from datetime import datetime
from typing import Any

from sqlalchemy import Connection

from packages.aigov.service import AiError
from packages.core.db import one, rows
from packages.core.hashing import sha256_json

AI_SNAPSHOT_VERSION = "ai-inventory-snapshot-1.0"
# 1.1: a chain longer than the decision allows is not usable; long chains no longer recurse.
# 1.2: a new scenario kind, one tool unavailable to one agent. The other kinds give the same results as in 1.1.
MODEL_VERSION = "ai-whatif-1.2"
MAX_CHAIN = 5                     # the same number as decide.MAX_CHAIN (a test compares them); decide is not imported here
MAX_RECORDS = 5000          # per kind; above it a snapshot is refused, never cut short
MAX_SNAPSHOTS = 50          # retained per tenant; snapshots are kept only when a person asks
SCENARIOS = {
    "paused_agent": "agents",
    "revoked_delegation": "delegations",
    "identity_unavailable": "identities",
    "destination_unavailable": "destinations",
    "tool_unavailable": "tools",
}
AGENT_TOOL = "agent_tool_unavailable"      # one tool taken from one agent's delegations; every other agent keeps it
NOT_MODELLED = {
    "stale_retrieval_index": "No retrieval index is recorded, so its state cannot be changed in a what-if.",
}
UNKNOWNS = [
    "Network reachability is not recorded: a usable delegation does not mean the agent can reach the tool or destination.",
    "No recovery time is recorded for an agent, a delegation or a destination, so no recovery estimate is given.",
    "No record says that a business service depends on an agent. Services are listed only because an asset that "
    "hosts an affected agent supports them; whether the service is affected is unknown.",
    "Declared permission is not use: a task that stays met may never have been carried out by its agent.",
]

QUERIES: dict[str, str] = {
    "agents": """SELECT a.external_id AS ref, a.status, a.approval_state, i.external_id AS identity_ref, s.external_id AS asset_ref
                 FROM ai_agents a LEFT JOIN identities i ON i.id = a.identity_id LEFT JOIN assets s ON s.id = a.asset_id
                 ORDER BY a.external_id LIMIT :lim""",
    "tools": """SELECT external_id AS ref, bool_or(status = 'approved') AS approved, count(*) AS versions
                FROM ai_tools GROUP BY external_id ORDER BY external_id LIMIT :lim""",
    "destinations": "SELECT external_id AS ref, status, max_classification FROM ai_destinations ORDER BY external_id LIMIT :lim",
    "delegations": """SELECT d.external_id AS ref, a.external_id AS agent_ref, p.external_id AS parent_ref, d.task_ref,
                             d.allowed_tools, d.destination_refs, i.external_id AS delegator_identity_ref,
                             d.starts_at, d.expires_at, d.revoked_at IS NOT NULL AS revoked
                      FROM ai_delegations d JOIN ai_agents a ON a.id = d.agent_id
                      LEFT JOIN ai_delegations p ON p.id = d.parent_id LEFT JOIN identities i ON i.id = d.delegator_identity_id
                      ORDER BY d.external_id LIMIT :lim""",
    "identities": """SELECT i.external_id AS ref, i.status FROM identities i
                     WHERE i.id IN (SELECT identity_id FROM ai_agents WHERE identity_id IS NOT NULL
                                    UNION SELECT delegator_identity_id FROM ai_delegations WHERE delegator_identity_id IS NOT NULL)
                     ORDER BY i.external_id LIMIT :lim""",
    "asset_services": """SELECT s.external_id AS asset_ref, b.external_id AS service_ref
                         FROM asset_services x JOIN assets s ON s.id = x.asset_id JOIN business_services b ON b.id = x.service_id
                         WHERE x.asset_id IN (SELECT asset_id FROM ai_agents WHERE asset_id IS NOT NULL)
                         ORDER BY s.external_id, b.external_id LIMIT :lim""",
}


def _iso(v: Any) -> Any:
    return v.isoformat() if isinstance(v, datetime) else v


def capture(conn: Connection) -> dict[str, Any]:
    """The declared AI inventory as it stands now, read with constant queries on the tenant connection."""
    content: dict[str, Any] = {}
    for kind, sql in QUERIES.items():
        found = rows(conn, sql, lim=MAX_RECORDS + 1)
        if len(found) > MAX_RECORDS:
            raise AiError(422, "snapshot_too_large", f"More than {MAX_RECORDS} {kind} records; no snapshot was taken.")
        content[kind] = [{k: sorted(v) if isinstance(v, list) else _iso(v) for k, v in r.items()} for r in found]
    return {"snapshot_version": AI_SNAPSHOT_VERSION, "digest": sha256_json(content), "content": content,
            "counts": {k: len(v) for k, v in content.items()}}


def _state(content: dict[str, Any], at: datetime, removed: tuple[str, str] | None,
           blocked: tuple[str, str] | None = None) -> dict[str, Any]:
    """Usable delegations and the task view, with one record optionally taken away, or one tool (``blocked``: agent, tool)
    taken from the delegations of one agent."""
    gone = {kind: set() for kind in SCENARIOS.values()}
    if removed:
        gone[removed[0]].add(removed[1])
    agents = {a["ref"]: a for a in content["agents"]}
    identity_ok = {i["ref"]: i["status"] == "active" and i["ref"] not in gone["identities"] for i in content["identities"]}
    tools_ok = {t["ref"] for t in content["tools"] if t["approved"] and t["ref"] not in gone["tools"]}
    dest_ok = {d["ref"] for d in content["destinations"] if d["status"] == "approved" and d["ref"] not in gone["destinations"]}
    delegations = {d["ref"]: d for d in content["delegations"]}
    why: dict[str, str | None] = {}

    def shape(ref: str) -> str | None:
        """Walk up from a delegation without recursion: a cycle, or more links than a decision would accept."""
        seen, cur, links = {ref}, ref, 1
        while delegations[cur]["parent_ref"] in delegations:
            cur = delegations[cur]["parent_ref"]
            if cur in seen:
                return "delegation_cycle"
            seen.add(cur)
            links += 1
        return "delegation_chain_too_long" if links > MAX_CHAIN else None

    def check(ref: str, trail: tuple[str, ...]) -> str | None:
        if ref in why:
            return why[ref]
        if ref in trail:                               # a delegation that narrows itself, directly or not
            return "delegation_cycle"
        d = delegations[ref]
        agent = agents.get(d["agent_ref"])
        reason: str | None = None
        if ref in gone["delegations"] or d["revoked"]:
            reason = "revoked"
        elif not (datetime.fromisoformat(d["starts_at"]) <= at < datetime.fromisoformat(d["expires_at"])):
            reason = "outside_validity"
        elif agent is None or agent["ref"] in gone["agents"] or agent["status"] != "active" or agent["approval_state"] != "approved":
            reason = "agent_not_available"
        elif agent["identity_ref"] and not identity_ok.get(agent["identity_ref"], False):
            reason = "agent_identity_not_available"
        elif d["delegator_identity_ref"] and not identity_ok.get(d["delegator_identity_ref"], False):
            reason = "delegator_not_available"
        elif d["parent_ref"]:
            if d["parent_ref"] not in delegations:
                reason = "parent_missing"
            elif shape(ref):
                reason = shape(ref)
            else:
                up = check(d["parent_ref"], (*trail, ref))
                reason = None if up is None else ("delegation_cycle" if up == "delegation_cycle" else "parent_not_usable")
        if reason != "delegation_cycle" or not trail:
            why[ref] = reason
        return reason

    for ref in sorted(delegations):
        why[ref] = check(ref, ())
    tasks: dict[str, dict[str, Any]] = {}
    for ref in sorted(delegations):
        d = delegations[ref]
        t = tasks.setdefault(d["task_ref"], {"delegations": [], "usable": [], "agents": set(), "tools": set(), "destinations": set()})
        t["delegations"].append(ref)
        if why[ref] is None:
            t["usable"].append(ref)
            t["agents"].add(d["agent_ref"])
            tools = set(d["allowed_tools"]) & tools_ok
            if blocked and d["agent_ref"] == blocked[0]:
                tools.discard(blocked[1])
            t["tools"] |= tools
            t["destinations"] |= set(d["destination_refs"]) & dest_ok
    return {"why": why, "tasks": tasks}


def baseline(content: dict[str, Any], at: datetime) -> dict[str, Any]:
    """Which recorded delegations are usable at ``at`` and why the others are not. Nothing is taken away."""
    st = _state(content, at, None)
    return {"evaluated_at": at.isoformat(), "delegations": len(st["why"]),
            "usable": sorted(r for r, v in st["why"].items() if v is None),
            "unusable": {r: v for r, v in sorted(st["why"].items()) if v is not None},
            "tasks_without_a_usable_delegation": sorted(t for t, v in st["tasks"].items() if not v["usable"]),
            "unknowns": UNKNOWNS[:1] + UNKNOWNS[3:]}


def evaluate(content: dict[str, Any], at: datetime, scenario: dict[str, str]) -> dict[str, Any]:
    """Baseline and scenario on the same snapshot. Pure: the same input gives the same output."""
    kind, ref = scenario["kind"], scenario["ref"]
    if kind in NOT_MODELLED:
        raise AiError(422, "scenario_not_modelled", NOT_MODELLED[kind])
    if kind not in SCENARIOS and kind != AGENT_TOOL:
        raise AiError(422, "unknown_scenario", "Scenario kinds: " + ", ".join(sorted([*SCENARIOS, AGENT_TOOL])) + ".")
    group = "tools" if kind == AGENT_TOOL else SCENARIOS[kind]
    if ref not in {r["ref"] for r in content[group]}:
        raise AiError(422, "unknown_reference", f"The snapshot holds no such record in {group}.")
    agent_ref = scenario.get("agent_ref") if kind == AGENT_TOOL else None
    if kind == AGENT_TOOL and agent_ref not in {r["ref"] for r in content["agents"]}:
        raise AiError(422, "unknown_reference", "The snapshot holds no such record in agents.")
    base = _state(content, at, None)
    after = _state(content, at, None, blocked=(agent_ref, ref)) if kind == AGENT_TOOL else _state(content, at, (group, ref))
    agent_asset = {a["ref"]: a["asset_ref"] for a in content["agents"]}
    services_of: dict[str, list[str]] = {}
    for r in content["asset_services"]:
        services_of.setdefault(r["asset_ref"], []).append(r["service_ref"])
    tasks, affected_agents = [], set()
    for name in sorted(base["tasks"]):
        b, a = base["tasks"][name], after["tasks"][name]
        if not b["usable"]:
            state = "unmet_in_baseline"
        elif not a["usable"]:
            state = "unmet"
        elif b["tools"] - a["tools"] or b["destinations"] - a["destinations"]:
            state = "degraded"
        else:
            state = "met"
        if state in ("unmet", "degraded"):
            affected_agents |= b["agents"]
        tasks.append({"task": name, "state": state, "usable_before": len(b["usable"]), "usable_after": len(a["usable"]),
                      "lost_delegations": sorted(set(b["usable"]) - set(a["usable"])),
                      "lost_tools": sorted(b["tools"] - a["tools"]), "lost_destinations": sorted(b["destinations"] - a["destinations"])})
    lost = {r: after["why"][r] for r in sorted(after["why"]) if base["why"][r] is None and after["why"][r] is not None}
    assets = sorted({agent_asset[a] for a in affected_agents if agent_asset.get(a)})
    services = sorted({s for x in assets for s in services_of.get(x, [])})        # a set: a shared service counts once
    count = {s: sum(1 for t in tasks if t["state"] == s) for s in ("met", "degraded", "unmet", "unmet_in_baseline")}
    return {
        "model_version": MODEL_VERSION, "scenario": {"kind": kind, "ref": ref, **({"agent_ref": agent_ref} if agent_ref else {})},
        "evaluated_at": at.isoformat(),
        "kind_of_result": "what-if on declared records; not a prediction and not an observation",
        "baseline": {"usable_delegations": sum(1 for v in base["why"].values() if v is None), "delegations": len(base["why"]),
                     "unusable": {r: v for r, v in sorted(base["why"].items()) if v is not None}},
        "scenario_result": {"usable_delegations": sum(1 for v in after["why"].values() if v is None),
                            "delegations_lost": lost, "tasks": count},
        "tasks": tasks,
        "services_supported_by_assets_hosting_affected_agents": {"count": len(services), "services": services, "assets": assets,
                                                                  "impact": "unknown"},
        # For one tool taken from one agent: the agent's usable delegations that name the tool. A task counts as "met with less"
        # only when no other agent's usable delegation for it still names the tool, so this list says what the agent itself loses.
        **({"agent_delegations_that_name_the_tool": sorted(d["ref"] for d in content["delegations"] if d["agent_ref"] == agent_ref
                                                           and ref in d["allowed_tools"] and base["why"][d["ref"]] is None)}
           if kind == AGENT_TOOL else {}),
        "estimated_recovery": None,
        "assumptions": ["A delegation needs its agent active and approved, the identities it names active, and the delegation "
                        "it narrows usable.", "A task is met while one delegation recorded for it is usable.",
                        "Only tools with an approved version and destinations with status approved count as available.",
                        *(["Only the named agent's delegations lose the tool; delegations of other agents keep it."] if kind == AGENT_TOOL else []),
                        f"A chain of more than {MAX_CHAIN} delegations is not usable, as a decision would refuse it. A delegation's "
                        "own lower depth limit is not in the snapshot: a decision may refuse a chain this result counts as usable."],
        "unknowns": UNKNOWNS,
    }


def diff(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """What differs between two snapshots, per kind, by reference. Says nothing about why or when it changed."""
    out: dict[str, Any] = {}
    for kind in QUERIES:
        key = (lambda r: f"{r['asset_ref']}|{r['service_ref']}") if kind == "asset_services" else (lambda r: r["ref"])
        left, right = {key(r): r for r in a.get(kind, [])}, {key(r): r for r in b.get(kind, [])}
        changed = [{"ref": k, "fields": sorted(f for f in left[k] if left[k][f] != right[k].get(f))}
                   for k in sorted(left.keys() & right.keys()) if left[k] != right[k]]
        out[kind] = {"added": sorted(right.keys() - left.keys()), "removed": sorted(left.keys() - right.keys()), "changed": changed}
    return out


# ---- stored snapshots and runs ---------------------------------------------------------------------

def retain(conn: Connection, tenant_id: str, actor_id: str, label: str) -> dict[str, Any]:
    from packages.core.audit import audit
    from packages.core.db import jdump, scalar
    if scalar(conn, "SELECT count(*) FROM ai_snapshots") >= MAX_SNAPSHOTS:
        raise AiError(409, "snapshot_limit", f"{MAX_SNAPSHOTS} snapshots are retained already; none was added.")
    if scalar(conn, "SELECT 1 FROM ai_snapshots WHERE label = :l", l=label):
        raise AiError(409, "label_in_use", "A snapshot with this label exists; snapshots are never replaced.")
    snap = capture(conn)
    row = one(conn, """INSERT INTO ai_snapshots (tenant_id, label, snapshot_version, digest, content, counts, taken_by)
                       VALUES (:t, :l, :v, :d, CAST(:c AS jsonb), CAST(:n AS jsonb), CAST(:u AS uuid))
                       RETURNING id, label, snapshot_version, digest, counts, taken_at""",
              t=tenant_id, l=label, v=snap["snapshot_version"], d=snap["digest"], c=jdump(snap["content"]), n=jdump(snap["counts"]),
              u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.snapshot.retain", object_type="ai_snapshot",
          object_id=str(row["id"]), reason=f"digest {snap['digest'][:12]}", after=snap["counts"])
    return row


def stored(conn: Connection, snapshot_id: str) -> dict[str, Any]:
    row = one(conn, "SELECT id, label, snapshot_version, digest, content, counts, taken_at FROM ai_snapshots WHERE id = CAST(:i AS uuid)",
              i=snapshot_id)
    if row is None:
        raise AiError(404, "not_found", "Snapshot not found.")
    if row["snapshot_version"] != AI_SNAPSHOT_VERSION or sha256_json(row["content"]) != row["digest"]:
        raise AiError(409, "snapshot_not_usable", "The stored snapshot has another version or no longer matches its digest.")
    return row


def as_of(conn: Connection, at: datetime | None) -> dict[str, Any]:
    """The inventory now, or the newest retained snapshot at or before ``at``. History is not reconstructed."""
    if at is None:
        snap = capture(conn)
        return {"available": True, "source": "current records", "taken_at": None, "label": None, **snap}
    row = one(conn, """SELECT id, label, snapshot_version, digest, content, counts, taken_at FROM ai_snapshots
                       WHERE taken_at <= :at ORDER BY taken_at DESC, id DESC LIMIT 1""", at=at)
    from packages.aigov.service import delegations_as_of
    history = {"delegations_as_recorded_then": sorted(delegations_as_of(conn, at), key=lambda r: r["external_id"]),
               "history_note": "Delegation limits and destination states have a recorded history; agents, tools and "
                               "identities do not, so only a kept snapshot shows those as they were."}
    if row is None:
        return {"available": False, "requested_as_of": at.isoformat(), **history,
                "reason": "No snapshot was retained at or before that time. Agents, tools and identities are updated in "
                          "place, so the whole inventory at that time cannot be reconstructed."}
    return {"available": True, "source": "retained snapshot", "requested_as_of": at.isoformat(), **history,
            "note": "This is the inventory when the snapshot was taken, not necessarily at the requested time: changes "
                    "between the two are not recorded.", **row}


def run(conn: Connection, tenant_id: str, actor_id: str, scenario: dict[str, str], snapshot_id: str | None,
        at: datetime | None, now: datetime) -> dict[str, Any]:
    from packages.core.audit import audit
    from packages.core.db import jdump
    if snapshot_id:
        snap = stored(conn, snapshot_id)
        moment = at or snap["taken_at"]
    else:
        snap, moment = capture(conn), at or now
    result = evaluate(snap["content"], moment, scenario)
    row = one(conn, """INSERT INTO ai_simulations (tenant_id, snapshot_id, snapshot_version, snapshot_digest, model_version, scenario,
                                                   evaluated_at, result, requested_by)
                       VALUES (:t, CAST(:s AS uuid), :sv, :sd, :mv, CAST(:sc AS jsonb), :at, CAST(:r AS jsonb), CAST(:u AS uuid))
                       RETURNING id, created_at""",
              t=tenant_id, s=snapshot_id, sv=snap["snapshot_version"], sd=snap["digest"], mv=MODEL_VERSION, sc=jdump(result["scenario"]),
              at=moment, r=jdump(result), u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.simulation.run", object_type="ai_simulation",
          object_id=str(row["id"]), reason=f"{scenario['kind']} on snapshot {snap['digest'][:12]}")
    return {"id": row["id"], "created_at": row["created_at"], "snapshot_id": snapshot_id, "snapshot_version": snap["snapshot_version"],
            "snapshot_digest": snap["digest"], "seed": None, "seed_note": "No random draws are made; the result follows from the input.",
            **result}
