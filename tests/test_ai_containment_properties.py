"""Generated requests while a pause is in effect: every request of the paused agent is denied and nothing else changes.

One tenant holds an applied pause of the scenario's agent; a second tenant with the same records and no pause is the
reference, asked in SHADOW so that it uses no budget. The requests are drawn as in test_ai_decision_properties.
"""
import itertools

from hypothesis import HealthCheck, event, example, given, settings

from packages.aigov import containment
from packages.core.db import rows, scalar
from tests.test_ai_containment import AGENT, _body, _evidence
from tests.test_ai_decision_properties import BASES, drawn
from tests.test_ai_governance import mode, seed

_example = itertools.count()
_held: dict = {}


def _pause(t) -> None:
    """Propose, have another person authorize, and apply a pause of the agent, as the containment tests do."""
    alert, sim = _evidence(t)
    with mode(t, "LOCAL_ENFORCE"):
        made = t.post("/ai/containment", _body(alert, sim)).json()
        ok = t.post(f"/ai/containment/{made['id']}/decision", {"decision": "approve", "comment": "ok", "expected_version": made["version"]},
                    role="approver").json()
        done = t.post(f"/ai/containment/{made['id']}/apply", {"expected_version": ok["version"]}).json()
    assert done["status"] == "applied" and done["in_effect"] is True, done
    _held["id"] = made["id"]


def _counts(t) -> dict:
    with t.conn() as c:
        return {"effects": scalar(c, "SELECT count(*) FROM ai_fixture_effects"), "alerts": scalar(c, "SELECT count(*) FROM alerts"),
                "reviews": scalar(c, "SELECT count(*) FROM ai_reviews"),
                "used": {r["external_id"]: r["calls_used"] for r in rows(c, "SELECT external_id, calls_used FROM ai_delegations ORDER BY 1")},
                "agent": rows(c, "SELECT status, approval_state, version FROM ai_agents WHERE external_id = :a", a=AGENT)}


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(d=drawn)
@example(d=(0, []))                                   # a request that is allowed without the pause
@example(d=(3, []))                                   # one that would be held for review
@example(d=(2, []))                                   # one that is denied anyway, with an alert
@example(d=(0, [("agent_ref", "not-in-inventory")]))  # another agent's request
def test_while_a_pause_is_in_effect_every_request_of_the_agent_is_denied_and_nothing_else_changes(tenant_a, tenant_b, d):
    n = next(_example)
    if n == 0:
        seed(tenant_a)
        seed(tenant_b, gateway="OBSERVE")
        _pause(tenant_a)
    base, changes = d
    p = {**BASES[base], **dict(changes), "request_id": f"pause-{n}"}
    with mode(tenant_b, "SHADOW"):
        reference = tenant_b.post("/ai/decisions", p).json()
    before = _counts(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        got = tenant_a.post("/ai/decisions", p).json()
        still = tenant_a.get(f"/ai/containment/{_held['id']}").json()
    after = _counts(tenant_a)
    assert still["status"] == "applied" and still["in_effect"] is True      # no request ends or extends the pause
    assert after["agent"] == before["agent"]                                 # the agent's own record is never written
    if p["agent_ref"] == AGENT:
        event(f"paused agent, without the pause: {reference['outcome']}")
        # Denied whatever was asked: nothing runs, no budget is used and no review is opened.
        assert got["outcome"] == "DENY" and got["local_effect"] is None, got
        assert (after["effects"], after["used"], after["reviews"]) == (before["effects"], before["used"], before["reviews"])
        if reference["outcome"] != "DENY":
            # What the pause alone stopped is denied for the pause, and a pause denial raises no alert.
            assert got["reason_codes"] == [containment.PAUSED] and got["alert_id"] is None and after["alerts"] == before["alerts"]
    else:
        event("another agent")
        # The pause names one agent: a request that names another is decided exactly as without it.
        assert (got["outcome"], got["reason_codes"]) == (reference["outcome"], reference["reason_codes"])
