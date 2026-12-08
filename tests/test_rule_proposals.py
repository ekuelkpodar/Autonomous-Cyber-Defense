"""A rule-change proposal is a record decided by a second person. It never changes a rule."""
import pytest
from sqlalchemy.exc import DBAPIError

from packages.core.db import execute, rows, scalar
from packages.detection import proposals as P
from packages.detection import rules as R
from tests.test_rule_replay import _events


def _setup(t):
    t.seed(events=False)
    assert t.post("/imports/assets", {"assets": [{"external_id": "demo-db-01", "name": "db", "asset_type": "server"}]}).status_code == 201
    assert t.post("/imports/events", {"events": _events(t.slug)}).status_code == 201
    t.drain()


def _state(t):
    with t.conn() as c:
        return {k: scalar(c, f"SELECT count(*) FROM {k}") for k in ("alerts", "alert_labels", "events", "outbox")}


def test_proposal_is_recorded_reviewed_by_a_second_person_and_changes_nothing(tenant_a, tenant_b):
    _setup(tenant_a)
    tenant_b.seed(events=False)
    before = _state(tenant_a)
    shipped = (R.AUTH_BURST.version, R.AUTH_BURST_THRESHOLD, R.AUTH_BURST.window_seconds, R.AUTH_BURST_HIGH)
    why = "Three failures in ten minutes are missed today on the database server."
    body = {"threshold": 3, "window_seconds": 600, "rationale": why}
    url = "/detection-rules/auth-failure-burst/proposals"
    # Who may propose, and what is refused.
    assert tenant_a.post(url, body, role="viewer").status_code == 403
    assert tenant_a.post(url, body, role="approver").status_code == 403
    assert tenant_a.post(url, {**body, "rationale": "too short"}).status_code == 422
    assert tenant_a.post(url, {"threshold": 3, "window_seconds": 600}).status_code == 422                 # reasons are required
    assert tenant_a.post("/detection-rules/no-such-rule/proposals", body).status_code == 404
    assert tenant_a.post("/detection-rules/kev-finding/proposals", body).json()["error"]["code"] == "not_replayable"
    same = {"threshold": R.AUTH_BURST_THRESHOLD, "window_seconds": R.AUTH_BURST.window_seconds, "rationale": why}
    assert tenant_a.post(url, same).json()["error"]["code"] == "no_change"
    # A client cannot hand in its own replay: unknown fields are refused, the server computes the numbers.
    assert tenant_a.post(url, {**body, "replay": {"difference": {"new_alerts": 0}}}).status_code == 422
    r = tenant_a.post(url, body)
    assert r.status_code == 201, r.text
    p = r.json()
    assert (p["status"], p["rule_version"], p["stale"], p["in_effect"], p["changes_rule"]) == ("pending", shipped[0], False, False, False)
    assert p["proposed_params"] == {"threshold": 3, "window_seconds": 600, "high_threshold": R.AUTH_BURST_HIGH}
    assert p["current_params"] == {"threshold": shipped[1], "window_seconds": shipped[2], "high_threshold": shipped[3]}
    assert p["replay"]["difference"]["new_alerts"] == 1 and p["replay"]["events_replayed"] == 37 and p["rationale"] == why
    assert "does not change the rule" in p["note"]
    # Read access, and tenant isolation.
    assert [x["id"] for x in tenant_a.get("/rule-proposals", role="viewer").json()["items"]] == [p["id"]]
    assert tenant_a.get(f"/rule-proposals/{p['id']}").json()["replay"] == p["replay"]
    assert tenant_b.get("/rule-proposals").json()["items"] == [] and tenant_b.get(f"/rule-proposals/{p['id']}").status_code == 404
    assert tenant_b.post(f"/rule-proposals/{p['id']}/review", {"decision": "approve"}, role="approver").status_code == 404
    assert tenant_a.get("/rule-proposals/not-a-uuid").status_code == 404
    # Review: not by an analyst, not by the proposer (even one with the reviewing role), then by someone else.
    review = f"/rule-proposals/{p['id']}/review"
    assert tenant_a.post(review, {"decision": "approve"}, role="analyst").status_code == 403
    own = tenant_a.post(url, {**body, "threshold": 4}, role="tenant_admin").json()
    refused = tenant_a.post(f"/rule-proposals/{own['id']}/review", {"decision": "approve"}, role="tenant_admin")
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "self_review_refused"
    assert tenant_a.get(f"/rule-proposals/{own['id']}").json()["status"] == "pending"
    assert tenant_a.post(review, {"decision": "maybe"}, role="approver").status_code == 422
    done = tenant_a.post(review, {"decision": "approve", "comment": "Agreed; raise it as a code change."}, role="approver").json()
    assert (done["status"], done["review_comment"], done["changes_rule"]) == ("approved", "Agreed; raise it as a code change.", False)
    assert done["reviewed_by"] == tenant_a.users["approver"] != done["submitted_by"]
    assert tenant_a.post(review, {"decision": "reject"}, role="approver").status_code == 409              # decided once
    # Withdrawal: only by the author, only while pending.
    assert tenant_a.post(f"/rule-proposals/{own['id']}/withdraw", role="analyst").status_code == 403
    assert tenant_a.post(f"/rule-proposals/{own['id']}/withdraw", role="tenant_admin").json()["status"] == "withdrawn"
    assert tenant_a.post(f"/rule-proposals/{p['id']}/withdraw").status_code == 409
    rejected = tenant_a.post(url, {**body, "threshold": 2}).json()
    assert tenant_a.post(f"/rule-proposals/{rejected['id']}/review", {"decision": "reject", "comment": "Too noisy."},
                         role="approver").json()["status"] == "rejected"
    # Nothing in detection moved: same rule, same alerts and labels, no work queued.
    assert (R.AUTH_BURST.version, R.AUTH_BURST_THRESHOLD, R.AUTH_BURST.window_seconds, R.AUTH_BURST_HIGH) == shipped
    assert _state(tenant_a) == before
    with tenant_a.conn() as c:
        log = [(a["action"], a["decision"]) for a in rows(c, """SELECT action, decision FROM audit_log
                                                              WHERE action LIKE 'rule.proposal.%' ORDER BY seq""")]
        assert log.count(("rule.proposal.create", "allow")) == 3 and ("rule.proposal.review", "deny") in log
        assert ("rule.proposal.review", "allow") in log and ("rule.proposal.withdraw", "allow") in log
        assert any("the rule is unchanged" in a["reason"] for a in rows(c, "SELECT reason FROM audit_log WHERE action = 'rule.proposal.review' AND reason IS NOT NULL"))
    # The database itself refuses a decision by the proposer.
    with pytest.raises(DBAPIError), tenant_a.conn() as c:
        execute(c, "UPDATE rule_change_proposals SET status = 'approved', reviewed_by = submitted_by, reviewed_at = now() "
                   "WHERE status = 'withdrawn'")


def test_a_proposal_goes_stale_when_the_rule_changes(tenant_a, monkeypatch):
    """The stored comparison describes one rule version. Once another is shipped it cannot be approved."""
    import dataclasses
    _setup(tenant_a)
    p = tenant_a.post("/detection-rules/auth-failure-burst/proposals",
                      {"threshold": 3, "window_seconds": 600, "rationale": "Three failures in ten minutes are missed today."}).json()
    assert p["stale"] is False
    newer = dataclasses.replace(R.AUTH_BURST, version=R.AUTH_BURST.version + "-next")
    monkeypatch.setattr(R, "AUTH_BURST", newer)
    monkeypatch.setattr(P.R, "AUTH_BURST", newer)
    got = tenant_a.get(f"/rule-proposals/{p['id']}").json()
    assert got["stale"] is True and got["status"] == "pending"                                             # derived on read, not stored
    r = tenant_a.post(f"/rule-proposals/{p['id']}/review", {"decision": "approve"}, role="approver")
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale"
    assert tenant_a.post(f"/rule-proposals/{p['id']}/review", {"decision": "reject", "comment": "Superseded."}, role="approver").json()["status"] == "rejected"
    # When the shipped rule has the proposed parameters, the record says so.
    monkeypatch.setattr(P.R, "AUTH_BURST_THRESHOLD", 3)
    assert tenant_a.get(f"/rule-proposals/{p['id']}").json()["in_effect"] is True
