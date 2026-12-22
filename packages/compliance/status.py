"""Deterministic control and obligation status.

Nothing here is stored. A status is computed from review records and evidence validity at the
moment it is asked for, so evidence that expires stops counting without any job having to run.
A status describes the evidence on file. It is not a statement that the tenant is compliant.
"""
from datetime import datetime
from typing import Any

RULES_VERSION = "control-status-1.0"
STATES = ("not_assessed", "unknown", "pass", "fail", "exception", "expired")
# Worst first. An obligation takes the worst status among the controls it requires.
WORST_FIRST = ("fail", "expired", "unknown", "not_assessed", "exception", "pass")


def control_status(links: list[dict[str, Any]], exceptions: list[dict[str, Any]], now: datetime) -> dict[str, Any]:
    """``links``: review_status, result, valid_until, integrity_ok (False = stored content no longer
    matches its recorded hash). ``exceptions``: review_status, expires_at.

    Only evidence that a second person accepted, that is inside its validity period and that is
    intact can produce ``pass`` or ``fail``. Everything else is one of the non-pass states.
    """
    active = [e for e in exceptions if e["review_status"] == "accepted" and e["expires_at"] > now]
    if active:
        until = max(e["expires_at"] for e in active)
        return _out("exception", f"an approved exception is active until {until.isoformat()}", until)
    lapsed = [e for e in exceptions if e["review_status"] == "accepted"]
    note = "; an earlier exception has expired" if lapsed else ""
    if not links:
        return _out("not_assessed", "no evidence has been linked to this control" + note)
    accepted = [li for li in links if li["review_status"] == "accepted"]
    broken = [li for li in accepted if li.get("integrity_ok") is False]
    intact = [li for li in accepted if li.get("integrity_ok") is not False]
    current = [li for li in intact if li["valid_until"] is not None and li["valid_until"] > now]
    failing = [li for li in current if li["result"] == "fail"]
    # Only a recorded pass counts towards a pass. A result this code does not know is named, never read as one.
    odd = [li for li in current if li["result"] not in ("pass", "fail")]
    if odd and not failing:
        return _out("unknown", f"{len(odd)} accepted evidence item(s) record a result that is not pass or fail" + note)
    if failing:
        return _out("fail", f"{len(failing)} accepted, current evidence item(s) record a failure" + note,
                    min(li["valid_until"] for li in failing))
    if current:
        until = min(li["valid_until"] for li in current)
        extra = f"; {len(broken)} other item(s) ignored because stored content no longer matches its hash" if broken else ""
        return _out("pass", f"{len(current)} accepted evidence item(s) are current; the earliest expires "
                            f"{until.isoformat()}" + extra + note, until)
    if broken:
        return _out("unknown", "accepted evidence no longer matches its recorded hash and is not counted" + note)
    if any(li["valid_until"] is not None for li in intact):
        return _out("expired", "all accepted evidence is past its validity period" + note)
    if intact:
        return _out("unknown", "accepted evidence has no validity period and is not counted" + note)
    pending = sum(1 for li in links if li["review_status"] == "pending")
    return _out("unknown", (f"{pending} evidence item(s) await review" if pending
                            else "all submitted evidence was rejected") + note)


def obligation_status(applicability: str, reviewed_control_statuses: list[str], draft_mappings: int) -> dict[str, Any]:
    counts = {s: reviewed_control_statuses.count(s) for s in STATES if s in reviewed_control_statuses}
    if applicability == "not_reviewed":
        return {"status": "not_assessed", "reason": "applicability has not been reviewed", "control_counts": counts}
    if applicability == "not_applicable":
        return {"status": "not_applicable", "reason": "reviewed as not applicable to this tenant",
                "control_counts": counts}
    if applicability != "applicable":
        return {"status": "unknown", "reason": "applicability has a value this version does not know", "control_counts": counts}
    if not reviewed_control_statuses:
        why = (f"{draft_mappings} control mapping(s) are still drafts" if draft_mappings
               else "no controls are mapped to this obligation")
        return {"status": "not_assessed", "reason": why, "control_counts": counts}
    if any(s not in WORST_FIRST for s in reviewed_control_statuses):
        return {"status": "unknown", "reason": "a mapped control has a status this version does not know", "control_counts": counts}
    worst = next(s for s in WORST_FIRST if s in reviewed_control_statuses)
    reason = f"worst status among {len(reviewed_control_statuses)} reviewed control mapping(s)"
    if draft_mappings:
        reason += f"; {draft_mappings} draft mapping(s) are not counted"
    return {"status": worst, "reason": reason, "control_counts": counts}


GAP_RULE_VERSION = "control-gap-1.0"


def control_gap(statuses: list[str]) -> dict[str, Any]:
    """Share of an asset's assessed controls that are not met, for the risk score's control-gap input.

    ``fail`` and ``exception`` are unmet (an approved exception accepts the gap, it does not close it);
    ``pass`` is met. ``not_assessed``, ``unknown`` and ``expired`` say nothing either way and are left
    out, so an asset with no assessed control has no control-gap value at all rather than a zero.
    """
    counts = {s: statuses.count(s) for s in STATES if s in statuses}
    unmet = counts.get("fail", 0) + counts.get("exception", 0)
    assessed = unmet + counts.get("pass", 0)
    return {"control_gap": round(unmet / assessed, 4) if assessed else None, "assessed_controls": assessed,
            "unmet_controls": unmet, "control_counts": counts, "rule": GAP_RULE_VERSION}


def _out(status: str, reason: str, until: datetime | None = None) -> dict[str, Any]:
    return {"status": status, "reason": reason, "status_valid_until": until, "rules_version": RULES_VERSION}
