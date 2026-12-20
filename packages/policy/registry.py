"""Versioned action registry. Plans may only reference these typed actions.

There is no field for commands, scripts or free-form tool arguments. R3 entries exist so that
the platform can demonstrate and test denial; no connector implements them.
"""
from dataclasses import dataclass

REGISTRY_VERSION = "2026.12.2"


@dataclass(frozen=True)
class ActionType:
    id: str
    title: str
    policy_class: str  # R0..R4
    external_write: bool
    preconditions: tuple[str, ...]
    description: str


ACTIONS: dict[str, ActionType] = {a.id: a for a in [
    ActionType("open_patch_review", "Open internal patch review", "R2", False,
               ("targets_exist", "open_finding_on_target"),
               "Record an internal review task to assess patching the affected component."),
    ActionType("request_account_review", "Request account access review", "R2", False,
               ("targets_exist",),
               "Record an internal request for the asset owner to review recent authentication activity."),
    ActionType("recommend_isolation_review", "Recommend isolation review (simulation)", "R2", False,
               ("targets_exist", "targets_not_safety_critical"),
               "Simulate the service impact of isolating the asset and record a recommendation. "
               "Nothing is isolated."),
    ActionType("pause_agent_workflow_review", "Review pausing an AI agent workflow (simulation)", "R2", False,
               ("targets_exist", "targets_not_safety_critical"),
               "Simulate which services would be affected if the workload an AI agent runs on were paused, and record "
               "the recommendation for a second person. Nothing is paused."),
    ActionType("isolate_endpoint", "Isolate endpoint (external change)", "R3", True,
               ("targets_exist", "targets_not_safety_critical"),
               "Would change an external endpoint. Not implemented; always denied in the MVP."),
    ActionType("modify_firewall_rule", "Modify firewall rule (external change)", "R3", True,
               ("targets_exist",),
               "Would change external network configuration. Not implemented; always denied in the MVP."),
    ActionType("ot_setpoint_change", "Change OT set point", "R4", True, ("targets_exist",),
               "Safety-critical physical control change. Prohibited in platform scope."),
]}
