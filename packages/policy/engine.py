"""Deterministic, default-deny policy engine.

Independent of any model output: inputs are server-side facts only. Every decision carries the
policy version and the rule that produced it. See docs/decisions/0003-policy-engine.md for why
this is Python rather than OPA/Rego in the MVP.
"""
import functools
from dataclasses import dataclass, field
from typing import Any

from packages.core import telemetry
from packages.policy.registry import ACTIONS

POLICY_VERSION = "mvp-2026.12.3"
CLASS_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3, "R4": 4}

# permission -> (policy class, roles allowed)
PERMISSIONS: dict[str, tuple[str, frozenset[str]]] = {
    "reference.read": ("R0", frozenset({"viewer", "analyst", "approver", "auditor", "tenant_admin"})),
    "tenant.read": ("R1", frozenset({"viewer", "analyst", "approver", "auditor", "tenant_admin"})),
    "audit.read": ("R1", frozenset({"auditor", "tenant_admin"})),
    "inventory.import": ("R2", frozenset({"analyst", "tenant_admin"})),
    "events.import": ("R2", frozenset({"analyst", "tenant_admin"})),
    # D-13: the only thing a machine credential may do. No person holds this role and it is in no other entry.
    "ai.events.import_signed": ("R2", frozenset({"machine_collector"})),
    # Owner decision of 2026-12-22: the only thing an agent runtime's credential may do. No person holds this role.
    "ai.propose_signed": ("R2", frozenset({"machine_agent_runtime"})),
    "machine_credential.manage": ("R2", frozenset({"tenant_admin"})),
    "alert.triage": ("R2", frozenset({"analyst", "tenant_admin"})),
    "incident.write": ("R2", frozenset({"analyst", "tenant_admin"})),
    "evidence.write": ("R2", frozenset({"analyst", "tenant_admin"})),
    "agent.run": ("R2", frozenset({"analyst", "tenant_admin"})),
    "plan.write": ("R2", frozenset({"analyst", "tenant_admin"})),
    "plan.review": ("R2", frozenset({"approver", "tenant_admin"})),
    "risk.simulate": ("R2", frozenset({"analyst", "tenant_admin"})),
    "rule.replay": ("R1", frozenset({"analyst", "tenant_admin"})),
    # A proposal and its review are records; neither changes a rule.
    "rule.propose": ("R2", frozenset({"analyst", "tenant_admin"})),
    "rule.review": ("R2", frozenset({"approver", "tenant_admin"})),
    "compliance.write": ("R2", frozenset({"analyst", "tenant_admin"})),
    "compliance.review": ("R2", frozenset({"approver", "tenant_admin"})),
    "export.create": ("R2", frozenset({"analyst", "auditor", "tenant_admin"})),
    # AI governance. Proposals and events are records; a review releases one identical request once.
    "ai.inventory.write": ("R2", frozenset({"analyst", "tenant_admin"})),
    "ai.propose": ("R2", frozenset({"analyst", "tenant_admin"})),
    "ai.review": ("R2", frozenset({"approver", "tenant_admin"})),
    # Local containment (directive of 2026-12-29): records inside this application. The proposer never authorizes, and
    # the person who applied one never verifies it (checked in packages/aigov/containment.py, not by role alone).
    "ai.containment.operate": ("R2", frozenset({"analyst", "tenant_admin"})),
    "ai.containment.authorize": ("R2", frozenset({"approver", "tenant_admin"})),
    "ai.containment.verify": ("R2", frozenset({"approver", "auditor", "tenant_admin"})),
    "connector.sync": ("R2", frozenset({"tenant_admin"})),
    "tenant.admin": ("R2", frozenset({"tenant_admin"})),
}


@dataclass(frozen=True)
class PolicyConfig:
    """MVP ceiling is R2. Raising it is a code and review change, not a tenant setting."""
    max_allowed_class: str = "R2"


@dataclass(frozen=True)
class Decision:
    allow: bool
    rule: str
    reason: str
    policy_version: str = POLICY_VERSION
    requirements: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"allow": self.allow, "rule": self.rule, "reason": self.reason,
                "policy_version": self.policy_version, "requirements": self.requirements}


def _counted(kind: str):
    """Count every decision by outcome and rule. Observation only: the decision is returned unchanged."""
    def wrap(fn):
        @functools.wraps(fn)
        def inner(*args: Any, **kwargs: Any) -> Decision:
            d = fn(*args, **kwargs)
            telemetry.count("acip.policy.decisions", kind=kind, outcome="allow" if d.allow else "deny", rule=d.rule)
            return d
        return inner
    return wrap


@_counted("permission")
def authorize(role: str | None, permission: str) -> Decision:
    entry = PERMISSIONS.get(permission)
    if entry is None:
        return Decision(False, "default_deny", f"unknown permission {permission!r}")
    _cls, roles = entry
    if role in roles:
        return Decision(True, "role_permission", f"role {role} may {permission}")
    return Decision(False, "default_deny", f"role {role} may not {permission}")


@_counted("plan")
def evaluate_plan(
    *,
    action_type: str,
    actor_role: str | None,
    targets: list[dict[str, Any]],
    requested_target_count: int,
    emergency_stop: bool,
    config: PolicyConfig = PolicyConfig(),
) -> Decision:
    """Evaluate a proposed action plan. ``targets`` are tenant-scoped asset rows found by the server.

    Rule order is fixed. A model recommendation is not an input and cannot change the result.
    """
    action = ACTIONS.get(action_type)
    if action is None:
        return Decision(False, "unknown_action", f"action type {action_type!r} is not in the registry")
    if not authorize(actor_role, "plan.write").allow:
        return Decision(False, "role_denied", f"role {actor_role} may not create plans")
    if action.policy_class == "R4":
        return Decision(False, "r4_prohibited",
                        "safety-critical, destructive or offensive actions are prohibited in platform scope")
    if len(targets) != requested_target_count or not targets:
        return Decision(False, "target_out_of_scope",
                        "one or more targets are not assets of this tenant")
    if emergency_stop and action.external_write:
        return Decision(False, "emergency_stop", "emergency stop is active: external actions are disabled")
    protected = [t for t in targets if t.get("safety_class") in ("ot", "safety_critical")]
    if protected and (action.external_write or "targets_not_safety_critical" in action.preconditions):
        return Decision(False, "safety_observation_only",
                        "OT and safety-critical assets are observation-only; no approval can override this")
    if CLASS_ORDER[action.policy_class] > CLASS_ORDER[config.max_allowed_class]:
        return Decision(False, "class_ceiling",
                        f"{action.policy_class} actions (external changes) are denied in the MVP")
    return Decision(True, "r2_internal_simulation",
                    "internal, simulation-only action within tenant scope",
                    requirements={"separate_approver": True, "approver_roles": ["approver", "tenant_admin"]})
