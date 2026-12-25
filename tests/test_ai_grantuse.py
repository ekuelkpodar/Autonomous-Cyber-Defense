"""A delegation's limits next to the requests made under it here: counts of decision records, never a claim of use."""
from packages.aigov import demo, grantuse
from packages.core.db import execute, scalar


def _grant(tenant, ref="grant-01"):
    with tenant.conn() as c:
        demo.seed_freight(c, tenant.id, tenant.users["analyst"], "SHADOW")
        return str(scalar(c, "SELECT id FROM ai_delegations WHERE external_id = :r", r=ref))


def test_granted_items_are_shown_with_what_was_requested_and_what_this_service_answered(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    did = _grant(tenant_a)
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("ai_decisions", "alerts", "audit_log", "ai_delegation_revisions")}
    out = tenant_a.get(f"/ai/delegations/{did}/requests", role="viewer").json()
    assert out["external_id"] == "grant-01" and out["window_days"] == 30 and out["complete"] is True and out["capped"] is False
    with tenant_a.conn() as c:
        mine = scalar(c, "SELECT count(*) FROM ai_decisions WHERE delegation_ref = 'grant-01'")
        # Reading the comparison writes nothing: no decision, alert, audit entry or revision.
        assert before == {t: scalar(c, f"SELECT count(*) FROM {t}") for t in before}
    assert out["requests_under_this_delegation"] == mine
    actions = {x["value"]: x for x in out["action"]["granted"]}
    assert actions["load.read"]["state"] == "requested_and_allowed" and actions["load.read"]["allowed"] == 2
    # Granted and asked for, but never answered with allow: that is its own state, not "used".
    assert actions["message.send"]["state"] == "requested_never_allowed" and actions["message.send"]["allowed"] == 0
    assert actions["message.send"]["denied"] + actions["message.send"]["held"] == actions["message.send"]["requests"] == 3
    # What was asked for outside the grant is listed with what this service answered.
    assert [(x["value"], x["allowed"], x["denied"]) for x in out["action"]["requested_outside_grant"]] == [("payment.instruction_change", 0, 1)]
    assert {x["value"] for x in out["destination"]["requested_outside_grant"]} == {"broker-new", "recipient-unknown"}
    for name in ("action", "tool", "resource", "destination"):
        for x in out[name]["granted"]:
            assert x["requests"] == x["allowed"] + x["denied"] + x["held"] + x["no_decision"]
    # The wording keeps a request apart from use, and an allow in SHADOW apart from an action.
    assert "not a record that the action took place" in out["note"] and "would allow" in out["note"] and "does not mean unused" in out["note"]
    assert "score" not in out and "recommendation" not in str(out).lower()
    # Another tenant cannot read it.
    assert tenant_b.get(f"/ai/delegations/{did}/requests").status_code == 404


def test_a_grant_nobody_asked_under_and_a_capped_read_are_said_plainly(tenant_a, monkeypatch):
    tenant_a.seed()
    idle = _grant(tenant_a, "grant-expired")
    with tenant_a.conn() as c:
        asked = scalar(c, "SELECT count(*) FROM ai_decisions WHERE delegation_ref = 'grant-expired' AND outcome = 'ALLOW'")
    out = tenant_a.get(f"/ai/delegations/{idle}/requests").json()
    assert asked == 0 and all(x["allowed"] == 0 for name in ("action", "tool") for x in out[name]["granted"])
    assert {x["state"] for x in out["action"]["granted"]} <= {"requested_never_allowed", "not_requested_here"}
    # With more decisions in the window than the cap, the answer says it is partial instead of passing as complete.
    monkeypatch.setattr(grantuse, "DECISION_CAP", 3)
    capped = tenant_a.get(f"/ai/delegations/{_grant(tenant_a)}/requests").json()
    assert capped["capped"] is True and capped["complete"] is None and capped["decisions_examined"] == 3
    assert "Only the newest 3 decisions were examined" in capped["note"]


def test_an_outcome_that_is_no_allow_deny_or_hold_is_counted_apart_and_never_as_a_denial(tenant_a):
    tenant_a.seed()
    did = _grant(tenant_a)
    url = f"/ai/delegations/{did}/requests"
    item = lambda: {x["value"]: x for x in tenant_a.get(url, role="viewer").json()["action"]["granted"]}["load.read"]  # noqa: E731
    before = item()
    cols = ("tenant_id, request_id, request_digest, run_ref, agent_id, agent_ref, tool_ref, tool_version, action, resource_ref, "
            "destination_ref, delegation_ref, task_ref, reason_codes, facts, obligations, policy_version, mode, decided_at, expires_at")
    with tenant_a.conn() as c:
        # The schema allows a stored "could not be decided". Nothing writes one today, so the test stores one itself.
        execute(c, f"""INSERT INTO ai_decisions (id, outcome, {cols}) SELECT gen_random_uuid(), 'UNAVAILABLE', {cols} FROM ai_decisions
                       WHERE delegation_ref = 'grant-01' AND action = 'load.read' LIMIT 1""")
    read = item()
    assert before["no_decision"] == 0 and read["no_decision"] == 1 and read["requests"] == before["requests"] + 1
    assert (read["allowed"], read["denied"], read["held"]) == (before["allowed"], before["denied"], before["held"])
