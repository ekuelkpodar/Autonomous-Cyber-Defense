"""Recorded proposals to change a rule's parameters, decided by a second person.

A proposal is the paper trail of a rule change, not the change. The server runs the replay itself
when the proposal is made (a client cannot hand in its own numbers) and stores the result with
the proposer's reasons. Someone else then approves or rejects it. Approval changes nothing in
detection: the rule, its threshold and its version are code, and they change through a code
change that cites the proposal. Nothing in this module is read by the detection engine.

Read-time facts, never stored: ``stale`` (the shipped rule has a different version than the one
the replay compared against, so the evidence no longer describes it) and ``in_effect`` (the
shipped rule already has the proposed parameters).
"""
from datetime import datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import jdump, one, rows
from packages.detection import rules as R
from packages.detection.replay import replay_auth_burst

PROPOSAL_VERSION = "rule-proposal-1.0"
NOTE = ("A record of a proposed change and of who agreed to it. Approving it does not change the rule: "
        "the shipped rule changes only through a code change, which should cite this proposal.")


class ProposalError(Exception):
    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _shipped() -> dict[str, Any]:
    return {"rule_version": R.AUTH_BURST.version, "threshold": R.AUTH_BURST_THRESHOLD,
            "window_seconds": R.AUTH_BURST.window_seconds or 600, "high_threshold": R.AUTH_BURST_HIGH}


def _view(row: dict[str, Any]) -> dict[str, Any]:
    shipped = _shipped()
    keys = ("threshold", "window_seconds", "high_threshold")
    return {**row, "stale": row["rule_version"] != shipped["rule_version"],
            "in_effect": all(row["proposed_params"].get(k) == shipped[k] for k in keys),
            "shipped": shipped, "changes_rule": False, "note": NOTE}


def create_proposal(conn: Connection, tenant_id: str, actor_id: str, rule_id: str, threshold: int,
                    window_seconds: int, high_threshold: int | None, since: datetime | None,
                    until: datetime | None, rationale: str) -> dict[str, Any]:
    """Run the replay now and store it with the candidate and the reasons. May raise
    ``ReplayTooLarge`` or ``ValueError`` from the replay."""
    replay = replay_auth_burst(conn, threshold, window_seconds, high_threshold, since, until)
    current, proposed = replay["current"], replay["candidate"]
    params = ("threshold", "window_seconds", "high_threshold")
    if all(current[k] == proposed[k] for k in params):
        raise ProposalError("no_change", "The candidate is the rule as shipped; there is nothing to propose.", 422)
    row = one(conn, """INSERT INTO rule_change_proposals (tenant_id, rule_id, rule_version, current_params,
                         proposed_params, replay, rationale, submitted_by)
                       VALUES (:t, :r, :v, CAST(:c AS jsonb), CAST(:p AS jsonb), CAST(:x AS jsonb), :why, :a)
                       RETURNING *""",
              t=tenant_id, r=rule_id, v=current["rule_version"], c=jdump({k: current[k] for k in params}),
              p=jdump({k: proposed[k] for k in params}), x=jdump(replay), why=rationale.strip(), a=actor_id) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="rule.proposal.create", object_type="rule_change_proposal",
          object_id=str(row["id"]), reason=rationale.strip()[:400],
          after={"rule": rule_id, "rule_version": current["rule_version"], "proposed": row["proposed_params"],
                 "events_replayed": replay["events_replayed"]})
    return _view(row)


def list_proposals(conn: Connection, rule_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
    found = rows(conn, """SELECT * FROM rule_change_proposals WHERE (CAST(:r AS text) IS NULL OR rule_id = :r)
                          ORDER BY created_at DESC, id LIMIT :n""", r=rule_id, n=limit)
    return [_view(r) for r in found]


def get_proposal(conn: Connection, proposal_id: str) -> dict[str, Any] | None:
    row = one(conn, "SELECT * FROM rule_change_proposals WHERE id = CAST(:i AS uuid)", i=proposal_id)
    return _view(row) if row else None


def _locked(conn: Connection, proposal_id: str) -> dict[str, Any]:
    row = one(conn, "SELECT * FROM rule_change_proposals WHERE id = CAST(:i AS uuid) FOR UPDATE", i=proposal_id)
    if row is None:
        raise ProposalError("not_found", "Proposal not found.", 404)
    if row["status"] != "pending":
        raise ProposalError("invalid_state", f"This proposal was already {row['status']}.")
    return row


def review_proposal(conn: Connection, tenant_id: str, actor_id: str, proposal_id: str, decision: str,
                    comment: str | None) -> dict[str, Any]:
    """Approve or reject a pending proposal. Never by its author, and never once the rule it was
    replayed against has been replaced: the stored comparison would describe another rule."""
    row = _locked(conn, proposal_id)
    if str(row["submitted_by"]) == str(actor_id):       # the caller audits the refusal after rolling back
        raise ProposalError("self_review_refused", "A proposal must be decided by someone other than its author.", 403)
    if decision == "approve" and _view(row)["stale"]:
        raise ProposalError("stale", "The rule has changed since this replay was run. Reject or withdraw this "
                                     "proposal and make a new one against the current rule.")
    status = "approved" if decision == "approve" else "rejected"
    out = one(conn, """UPDATE rule_change_proposals SET status = :s, reviewed_by = :a, reviewed_at = now(),
                         review_comment = :c, updated_at = now(), version = version + 1 WHERE id = :i RETURNING *""",
              s=status, a=actor_id, c=(comment or "").strip() or None, i=row["id"]) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="rule.proposal.review", object_type="rule_change_proposal",
          object_id=str(row["id"]), decision="allow" if status == "approved" else "deny",
          reason=((comment or "").strip() or status)[:400] + " (record only; the rule is unchanged)",
          before={"status": "pending"}, after={"status": status})
    return _view(out)


def withdraw_proposal(conn: Connection, tenant_id: str, actor_id: str, proposal_id: str) -> dict[str, Any]:
    row = _locked(conn, proposal_id)
    if str(row["submitted_by"]) != str(actor_id):
        raise ProposalError("forbidden", "Only its author can withdraw a proposal.", 403)
    out = one(conn, """UPDATE rule_change_proposals SET status = 'withdrawn', updated_at = now(),
                         version = version + 1 WHERE id = :i RETURNING *""", i=row["id"]) or {}
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="rule.proposal.withdraw", object_type="rule_change_proposal",
          object_id=str(row["id"]), before={"status": "pending"}, after={"status": "withdrawn"})
    return _view(out)
