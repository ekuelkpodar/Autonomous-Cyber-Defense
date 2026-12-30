"""How far this platform may go by itself, as one explicit table (directive of 2026-12-29, section 25).

``ceiling`` is pure. It takes what kind of evidence there is, the gateway mode and the safety class of the asset the
agent runs on, and returns the highest level allowed with the reason for every cap. Weaker evidence, a less
enforcing mode or a protected asset can only lower the result, never raise it (a property test checks this), and
nothing returns a level above ``MAX_AVAILABLE``: the two highest levels are named so that their absence is visible.

A level is a limit on this application's own behaviour. It is not a score, and it says nothing about an agent.
"""
from typing import Any

AUTONOMY_VERSION = "ai-autonomy-2026.12.3"
LEVELS: dict[str, dict[str, Any]] = {
    "A0": {"name": "observe only", "may": "Store what is sent. Nothing is evaluated.", "available": True},
    "A1": {"name": "analyse stored records", "may": "Evaluate read-only rules, baselines and specialists on stored records.", "available": True},
    "A2": {"name": "propose", "may": "Hold a typed proposal a person made. Nothing changes until another person decides.", "available": True},
    "A3": {"name": "deny at this service's own decision", "may": "Deny or hold a request sent to this service, by the deterministic policy.",
           "available": True},
    "A4": {"name": "local containment with a second person", "may": "Apply a reversible, lease-bound local containment that one person "
           "proposed and another authorized.", "available": True},
    "A5": {"name": "local action without a person", "may": "Apply a local action with no person's authorization.", "available": False,
           "reason": "Not built, by design: no rule, score, model or job may propose, authorize, apply or extend a containment."},
    "A6": {"name": "action outside this application", "may": "Change something outside this application.", "available": False,
           "reason": "Not built, by design: there is no external write connector and no execution state for anything external."},
}
ORDER = tuple(LEVELS)
MAX_AVAILABLE = "A4"
# Strongest first. What each kind of evidence can support at most.
EVIDENCE = {"policy_denial": ("A4", "A stored decision of the deterministic policy denied a request."),
            "rule_finding": ("A2", "A read-only rule found something in stored records: a person may propose, nothing more."),
            "reported_event": ("A1", "A source reported an event: it is a statement, not a decision of this service."),
            "anomaly": ("A1", "A value outside its usual range is not evidence of anything by itself."),
            "none": ("A1", "No evidence is named.")}
MODES = {"LOCAL_ENFORCE": ("A4", None), "SHADOW": ("A2", "In SHADOW a decision is recorded as what would happen; nothing is denied or applied."),
         "OBSERVE": ("A2", "In OBSERVE requests are not decided; nothing is denied or applied.")}
SAFETY = {"standard": ("A4", None),
          "ot": ("A1", "The agent runs on an OT asset: observation only, and no approval can override this."),
          "safety_critical": ("A1", "The agent runs on a safety-critical asset: observation only, and no approval can override this.")}
ACTION_LEVEL = {"pause_agent": "A4", "suspend_delegation": "A4", "block_agent_tool": "A4", "route_to_manual_review": "A4"}


def _min(*levels: str) -> str:
    return min(levels, key=ORDER.index)


def ceiling(evidence: str, mode: str, safety_class: str) -> dict[str, Any]:
    """The highest level allowed. An input this table does not know is treated as its most restrictive value."""
    ev = EVIDENCE.get(evidence, EVIDENCE["none"])
    md = MODES.get(mode, ("A0", f"Unknown gateway mode {mode!r}: nothing is evaluated."))
    sf = SAFETY.get(safety_class, ("A1", "The safety class of the agent's asset is not one this table knows: treated as protected."))
    level = _min(MAX_AVAILABLE, ev[0], md[0], sf[0])
    caps = [why for lvl, why in (ev, md, sf) if why and ORDER.index(lvl) < ORDER.index(MAX_AVAILABLE)]
    return {"level": level, "name": LEVELS[level]["name"], "caps": caps, "version": AUTONOMY_VERSION,
            "inputs": {"evidence": evidence, "mode": mode, "safety_class": safety_class}}


def allows(action: str, evidence: str, mode: str, safety_class: str) -> tuple[bool, dict[str, Any]]:
    """Whether an implemented action is within the ceiling. An action this table does not list is never allowed."""
    c = ceiling(evidence, mode, safety_class)
    need = ACTION_LEVEL.get(action)
    return (need is not None and ORDER.index(need) <= ORDER.index(c["level"])), {**c, "needed": need}


def table() -> dict[str, Any]:
    return {"version": AUTONOMY_VERSION, "levels": [{"id": k, **v} for k, v in LEVELS.items()], "highest_available": MAX_AVAILABLE,
            "evidence": {k: {"at_most": v[0], "why": v[1]} for k, v in EVIDENCE.items()},
            "modes": {k: {"at_most": v[0], "why": v[1]} for k, v in MODES.items()},
            "safety_classes": {k: {"at_most": v[0], "why": v[1]} for k, v in SAFETY.items()}, "actions": ACTION_LEVEL,
            "note": "A limit on what this application does by itself. Each input can only lower the level. Applying a containment needs A4; "
                    "proposing and authorizing one are steps of people and are possible in any mode."}
