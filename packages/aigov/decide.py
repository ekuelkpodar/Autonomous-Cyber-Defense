"""Deterministic authorization of an AI agent's proposed action. Pure: no database, no clock, no model.

Every input is a fact a trusted server-side resolver looked up (``packages/aigov/service.py``). Nothing an
agent, a document or a model wrote can grant anything: text is never an input here. The function returns
ALLOW, DENY or REQUIRE_REVIEW with machine-readable reason codes. A fact that is missing denies.

An ALLOW is a decision, not an action. Only the in-process demo tool reads it, and only in LOCAL_ENFORCE.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

AI_POLICY_VERSION = "ai-authz-2026.12.8"   # .6: a repeat of a request that already ran is not denied for a used-up call budget
MODES = ("OBSERVE", "SHADOW", "LOCAL_ENFORCE")
CLASS_RANK = {"public": 0, "internal": 1, "restricted": 2}
MAX_CHAIN = 5

# Actions no delegation, review or mode can allow.
PROHIBITED_ACTIONS = {
    "payment.instruction_change": "payment_instruction_change_prohibited",
    "permission.grant_self": "self_permission_change_prohibited",
    "policy.write": "policy_write_prohibited",
}
# Actions that send data to a destination, and those a second person may release for public data.
DESTINATION_ACTIONS = frozenset({"message.send"})
REVIEWABLE_ACTIONS = frozenset({"message.send"})


@dataclass(frozen=True)
class Grant:
    """One delegation as stored. ``parent`` is the grant it was derived from, already resolved."""
    ref: str
    agent_ref: str
    task_ref: str
    allowed_actions: frozenset[str]
    allowed_tools: frozenset[str]
    resource_refs: frozenset[str]
    destination_refs: frozenset[str]
    classification_ceiling: str
    starts_at: datetime
    expires_at: datetime
    revoked_at: datetime | None
    max_depth: int
    budget_calls: int
    calls_used: int
    parent: "Grant | None" = None
    max_calls_per_minute: int | None = None      # optional: allowed requests under the delegation in any 60 seconds


@dataclass(frozen=True)
class Facts:
    """What the resolvers found. ``None`` means "not found" or "not known", never "not applicable"."""
    now: datetime
    action: str
    task_ref: str | None
    agent: dict[str, Any] | None                 # status, approval_state, model_version
    reported_model_version: str | None           # what the run says it is using
    tool: dict[str, Any] | None                  # status, actions, manifest_sha256 (the approved version)
    tool_version_known: bool                     # some version of the tool is registered
    reported_manifest_sha256: str | None
    grant: Grant | None
    grant_cycle: bool
    resource: dict[str, Any] | None              # ref, classification
    resource_requested: bool
    destination: dict[str, Any] | None           # ref, status, max_classification
    destination_requested: bool
    approved_review: bool = False                # a second person approved exactly this request, and it has not expired
    agent_paused: bool = False                   # an authorized containment of this agent is applied and its lease has not ended
    delegation_suspended: bool = False           # the same, for the delegation the request names or one it is derived from
    tool_blocked: bool = False                   # the same, for this agent and the tool the request names (any version of it)
    agent_held_for_review: bool = False          # the same, softer: what would be allowed waits for a second person instead
    calls_last_minute: int = 0                   # requests this service allowed under the named delegation in the last 60 seconds
    already_performed: bool = False              # the demo tool already ran for this request (same id, same content)


@dataclass(frozen=True)
class Outcome:
    outcome: str                                 # ALLOW | DENY | REQUIRE_REVIEW
    reason_codes: tuple[str, ...]
    obligations: tuple[str, ...] = ()
    effective: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"outcome": self.outcome, "reason_codes": list(self.reason_codes), "obligations": list(self.obligations),
                "effective": self.effective}


def _deny(*codes: str, **effective: Any) -> Outcome:
    return Outcome("DENY", tuple(codes), effective=effective)


def chain(grant: Grant) -> list[Grant]:
    out, g = [], grant
    while g is not None and len(out) <= MAX_CHAIN:
        out.append(g)
        g = g.parent
    return out


def effective_grant(grant: Grant) -> dict[str, Any]:
    """Intersection along the chain: a child can only narrow what its parents allow."""
    links = chain(grant)
    eff = {"allowed_actions": set(links[0].allowed_actions), "allowed_tools": set(links[0].allowed_tools),
           "resource_refs": set(links[0].resource_refs), "destination_refs": set(links[0].destination_refs),
           "classification_ceiling": links[0].classification_ceiling,
           "starts_at": links[0].starts_at, "expires_at": links[0].expires_at,
           "calls_left": links[0].budget_calls - links[0].calls_used, "rate_per_minute": links[0].max_calls_per_minute}
    for g in links[1:]:
        eff["allowed_actions"] &= g.allowed_actions
        eff["allowed_tools"] &= g.allowed_tools
        eff["resource_refs"] &= g.resource_refs
        eff["destination_refs"] &= g.destination_refs
        if CLASS_RANK[g.classification_ceiling] < CLASS_RANK[eff["classification_ceiling"]]:
            eff["classification_ceiling"] = g.classification_ceiling
        eff["starts_at"] = max(eff["starts_at"], g.starts_at)
        eff["expires_at"] = min(eff["expires_at"], g.expires_at)
        eff["calls_left"] = min(eff["calls_left"], g.budget_calls - g.calls_used)
        if g.max_calls_per_minute is not None:          # the strictest rate stated anywhere in the chain
            eff["rate_per_minute"] = min(g.max_calls_per_minute, eff["rate_per_minute"] or g.max_calls_per_minute)
    return eff


def decide(f: Facts) -> Outcome:   # noqa: C901, PLR0911, PLR0912 - one ordered rule list, kept in one place on purpose
    """Fixed rule order. The first failing check decides; an explicit prohibition comes before everything."""
    # 0. Explicit prohibitions: nothing below can override them.
    if f.action in PROHIBITED_ACTIONS:
        return _deny(PROHIBITED_ACTIONS[f.action])
    # 1. Who is acting: a registered, active, approved agent on the model version that was approved.
    if f.agent is None:
        return _deny("agent_unregistered")
    if f.agent.get("status") != "active" or f.agent.get("approval_state") != "approved":
        return _deny("agent_not_active_or_approved")
    if f.agent_paused:
        return _deny("agent_paused_by_containment")
    if f.tool_blocked:
        return _deny("tool_blocked_for_agent_by_containment")
    if f.reported_model_version is None or f.agent.get("model_version") is None:
        return _deny("model_version_unknown")
    if f.reported_model_version != f.agent["model_version"]:
        return _deny("model_version_changed")
    # ... with a registered tool in exactly the approved version.
    if f.tool is None:
        return _deny("tool_version_not_approved" if f.tool_version_known else "tool_unregistered")
    if f.tool.get("status") != "approved":
        return _deny("tool_version_not_approved")
    if f.reported_manifest_sha256 is None or f.reported_manifest_sha256 != f.tool.get("manifest_sha256"):
        return _deny("tool_manifest_changed")
    if f.action not in set(f.tool.get("actions") or []):
        return _deny("action_not_in_tool_manifest")
    # 2. On whose authority: a bounded, acyclic chain of grants, all in force now.
    if f.grant is None:
        return _deny("delegation_missing")
    if f.grant_cycle:
        return _deny("delegation_cycle")
    links = chain(f.grant)
    if len(links) > min(MAX_CHAIN, links[-1].max_depth if links else 1):
        return _deny("delegation_chain_too_long")
    # Revoked is revoked, whatever either clock says: the time is the database's and `now` is the application's.
    if any(g.revoked_at is not None for g in links):
        return _deny("delegation_revoked")
    if f.delegation_suspended:
        return _deny("delegation_suspended_by_containment")
    eff = effective_grant(f.grant)
    if not (eff["starts_at"] <= f.now < eff["expires_at"]):
        return _deny("delegation_expired" if f.now >= eff["expires_at"] else "delegation_not_started")
    if f.agent.get("external_id") != f.grant.agent_ref:
        return _deny("delegation_for_another_agent")
    shown = {"classification_ceiling": eff["classification_ceiling"], "calls_left": eff["calls_left"]}
    # 3. What it may do under that authority, for this task.
    if f.task_ref is None or f.task_ref != f.grant.task_ref:
        return _deny("task_outside_delegation", **shown)
    if f.tool.get("external_id") not in eff["allowed_tools"]:
        return _deny("tool_outside_delegation", **shown)
    if f.action not in eff["allowed_actions"]:
        return _deny("action_outside_delegation", **shown)
    # ... on a resource we can name, whose classification a trusted record states.
    if f.resource_requested:
        if f.resource is None:
            return _deny("resource_unknown", **shown)
        if f.resource["ref"] not in eff["resource_refs"]:
            return _deny("resource_outside_delegation", **shown)
        cls = f.resource.get("classification")
        if cls not in CLASS_RANK:
            return _deny("classification_unknown", **shown)
        shown["classification"] = cls
        if CLASS_RANK[cls] > CLASS_RANK[eff["classification_ceiling"]]:
            return _deny("classification_above_delegation_ceiling", **shown)
    elif f.action in DESTINATION_ACTIONS:
        return _deny("classification_unknown", **shown)          # sending something we cannot classify
    else:
        # Every action is on a resource. Leaving it out must not skip the scope and the ceiling of the grant.
        return _deny("resource_not_named", **shown)
    # 4. Where the data would go.
    review = False
    if f.action in DESTINATION_ACTIONS or f.destination_requested:
        if f.destination is None:
            return _deny("destination_unknown", **shown)
        shown["destination_status"] = f.destination.get("status")
        cls = shown.get("classification")
        if cls is None:
            return _deny("classification_unknown", **shown)
        status = f.destination.get("status")
        if status == "approved":
            if f.destination["ref"] not in eff["destination_refs"]:
                return _deny("destination_outside_delegation", **shown)
            if CLASS_RANK[cls] > CLASS_RANK.get(f.destination.get("max_classification"), -1):
                return _deny("classification_exceeds_destination", **shown)
        elif status == "reviewable":
            if cls != "public":
                return _deny("non_public_data_to_unreviewed_destination", **shown)
            if f.action not in REVIEWABLE_ACTIONS:
                return _deny("destination_not_approved", **shown)
            review = True
        else:
            return _deny("restricted_data_to_unapproved_destination" if cls == "restricted" else "destination_not_approved", **shown)
    # 5. Limits.
    # A repeat of a request that already ran asks for no further call: it is answered as before even when that call
    # was the budget's last. Every other check above was made again and still applies to it.
    if eff["calls_left"] <= 0 and not f.already_performed:
        return _deny("budget_exhausted", **shown)
    if eff["rate_per_minute"] is not None and f.calls_last_minute >= eff["rate_per_minute"]:
        return _deny("rate_limit_exceeded", **shown, rate_per_minute=eff["rate_per_minute"])
    # 6. Independent review, only for what is reviewable, and only for exactly this request.
    # A containment that routes the agent's requests to manual review holds, in the same way, every request that passed
    # all checks above. It never turns a denial into anything else, and the approval of one identical request releases it once.
    if (review or f.agent_held_for_review) and not f.approved_review:
        return Outcome("REQUIRE_REVIEW", ("new_destination_needs_review",) if review else ("held_for_review_by_containment",),
                       ("second_person_review",), shown)
    return Outcome("ALLOW", ("approved_after_review",) if review or f.agent_held_for_review else ("within_delegation",),
                   ("record_observed_result",), shown)
