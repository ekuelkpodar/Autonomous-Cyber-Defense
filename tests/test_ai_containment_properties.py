"""Generated requests while a pause is in effect: every request of the paused agent is denied and nothing else changes.

One tenant holds an applied pause of the scenario's agent; a second tenant with the same records and no pause is the
reference, asked in SHADOW so that it uses no budget. The requests are drawn as in test_ai_decision_properties.
"""
import itertools
from datetime import UTC, datetime

from hypothesis import HealthCheck, event, example, given, settings
from hypothesis import strategies as st

from packages.aigov import containment, demo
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


# ---- a suspended delegation ------------------------------------------------------------------------------------
_suspend = itertools.count()
GRANTS = ("grant-01", "grant-01-child", "grant-02", "grant-expired")


def _suspend_grant_01(t) -> None:
    """Two more delegations of the agent (one derived from grant-01, one apart), then an applied suspension of grant-01."""
    grant = next(d for d in demo.inventory(datetime.now(UTC))["delegations"] if d["external_id"] == "grant-01")
    more = {"data_label": "synthetic", "agents": [], "tools": [], "resources": [], "destinations": [],
            "delegations": [{**grant, "external_id": "grant-02", "task_ref": "second-task"},
                            {**grant, "external_id": "grant-01-child", "parent": "grant-01", "budget_calls": 5}]}
    assert t.post("/ai/inventory", more, role="tenant_admin").status_code == 201


@settings(max_examples=50, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(d=drawn, grant=st.sampled_from(GRANTS))
@example(d=(0, []), grant="grant-01")                 # under the suspended delegation
@example(d=(0, []), grant="grant-01-child")           # under a grant derived from it
@example(d=(0, []), grant="grant-02")                 # under another delegation of the same agent
def test_a_suspension_denies_requests_under_that_delegation_and_decides_the_others_as_before(tenant_a, tenant_b, d, grant):
    n = next(_suspend)
    if n == 0:
        seed(tenant_a)
        seed(tenant_b, gateway="OBSERVE")
        for t in (tenant_a, tenant_b):
            _suspend_grant_01(t)
        with mode(tenant_a, "LOCAL_ENFORCE"):
            # The apply check needs an earlier allowed request under another delegation of the agent.
            other = {**BASES[0], "request_id": "sus-other", "delegation_ref": "grant-02", "task_ref": "second-task", "run_id": "run-sus"}
            assert tenant_a.post("/ai/decisions", other).json()["outcome"] == "ALLOW"
            alert, _ = _evidence(tenant_a)
            sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "revoked_delegation", "ref": "grant-01"}}).json()["id"]
            c = tenant_a.post("/ai/containment", {"action": "suspend_delegation", "agent_ref": AGENT, "delegation_ref": "grant-01", "alert_id": alert,
                                                  "simulation_id": sim, "reason": "Suspend the grant the denied request was made under.",
                                                  "lease_minutes": 30, "idempotency_key": "sus-1"}).json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/apply", {"expected_version": c["version"]}).json()
        assert c["status"] == "applied" and c["in_effect"] is True, c
    base, changes = d
    p = {**BASES[base], **dict(changes), "request_id": f"sus-{n}", "delegation_ref": grant}
    if grant == "grant-02":
        p["task_ref"] = "second-task"
    with mode(tenant_b, "SHADOW"):
        reference = tenant_b.post("/ai/decisions", p).json()
    before = _counts(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        got = tenant_a.post("/ai/decisions", p).json()
    after = _counts(tenant_a)
    under = grant in ("grant-01", "grant-01-child") and p["agent_ref"] == AGENT
    event(f"{'under the suspended delegation' if under else 'elsewhere'}, without it: {reference['outcome']}")
    if under:
        assert got["outcome"] == "DENY" and got["local_effect"] is None, got
        assert (after["effects"], after["used"], after["reviews"]) == (before["effects"], before["used"], before["reviews"])
        if reference["outcome"] != "DENY":
            assert got["reason_codes"] == [containment.SUSPENDED] and got["alert_id"] is None and after["alerts"] == before["alerts"]
    else:
        # A request under another delegation is not touched by the suspension. The reference tenant is asked in SHADOW,
        # which uses no budget, so a difference could only come from the budget of the enforcing tenant.
        if got["reason_codes"] != ["budget_exhausted"]:
            assert (got["outcome"], got["reason_codes"][0]) == (reference["outcome"], reference["reason_codes"][0]), (got, reference)


# ---- one tool blocked for one agent ----------------------------------------------------------------------------
_block = itertools.count()
_seen: set = set()
BLOCKED_TOOL = "broker-message"
TOOLS = (None, BLOCKED_TOOL, "load-board", "draft-memory", "shell-runner")       # None: the tool the drawn request names


@settings(max_examples=50, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(d=drawn, tool=st.sampled_from(TOOLS), version=st.sampled_from((None, "1.0", "1.1", "7")))
@example(d=(3, []), tool=None, version=None)                # the review case: it names the blocked tool
@example(d=(3, [("destination_ref", "broker-known")]), tool=None, version=None)     # the blocked tool in a request that is allowed without the block
@example(d=(0, []), tool=None, version=None)                # another tool of the same agent
@example(d=(0, []), tool=BLOCKED_TOOL, version="7")         # the blocked tool in a version nobody registered
def test_a_tool_block_denies_the_agents_requests_with_that_tool_and_decides_the_others_as_before(tenant_a, tenant_b, d, tool, version):
    n = next(_block)
    if n == 0:
        seed(tenant_a)
        seed(tenant_b, gateway="OBSERVE")
        with mode(tenant_a, "LOCAL_ENFORCE"):
            alert, _ = _evidence(tenant_a)                  # req-7: a denied request of the agent that named the tool
            sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "agent_tool_unavailable", "ref": BLOCKED_TOOL, "agent_ref": AGENT}}).json()["id"]
            c = tenant_a.post("/ai/containment", {"action": "block_agent_tool", "agent_ref": AGENT, "tool_ref": BLOCKED_TOOL, "alert_id": alert,
                                                  "simulation_id": sim, "reason": "Block the tool the denied request named.",
                                                  "lease_minutes": 30, "idempotency_key": "blk-1"}).json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/apply", {"expected_version": c["version"]}).json()
        assert c["status"] == "applied" and c["in_effect"] is True, c
    base, changes = d
    p = {**BASES[base], **dict(changes), "request_id": f"blk-{n}"}
    if tool:
        p["tool_ref"] = tool
    if version:
        p["tool_version"] = version
    with mode(tenant_b, "SHADOW"):
        reference = tenant_b.post("/ai/decisions", p).json()
    before = _counts(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        got = tenant_a.post("/ai/decisions", p).json()
    after = _counts(tenant_a)
    under = p["tool_ref"] == BLOCKED_TOOL and p["agent_ref"] == AGENT
    event(f"{'the blocked tool' if under else 'elsewhere'}, without the block: {reference['outcome']}")
    if under:
        assert got["outcome"] == "DENY" and got["local_effect"] is None, got
        assert (after["effects"], after["used"], after["reviews"]) == (before["effects"], before["used"], before["reviews"])
        if reference["outcome"] != "DENY":
            _seen.add(reference["outcome"])
            assert got["reason_codes"] == [containment.BLOCKED] and got["alert_id"] is None and after["alerts"] == before["alerts"]
        # The fixed examples come first: by the time generated cases run, both kinds of request the block alone denies were seen.
        assert n < 4 or _seen >= {"ALLOW", "REQUIRE_REVIEW"}, _seen
    elif got["reason_codes"] != ["budget_exhausted"]:
        # Another tool, or another agent with this tool, is decided as in the tenant without the block (which is asked in
        # SHADOW and so uses no budget: only the enforcing tenant's budget could differ).
        assert (got["outcome"], got["reason_codes"][0]) == (reference["outcome"], reference["reason_codes"][0]), (got, reference)


_hold = itertools.count()
_hold_seen: set = set()


@settings(max_examples=50, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(d=drawn)
@example(d=(0, []))                                   # allowed without the hold: it must wait for a second person
@example(d=(3, []))                                   # held for review anyway, for its own reason
@example(d=(2, []))                                   # denied anyway, with an alert
@example(d=(0, [("agent_ref", "not-in-inventory")]))  # another agent's request
def test_a_hold_makes_what_would_be_allowed_wait_for_review_and_decides_everything_else_as_before(tenant_a, tenant_b, d):
    n = next(_hold)
    if n == 0:
        seed(tenant_a)
        seed(tenant_b, gateway="OBSERVE")
        with mode(tenant_a, "LOCAL_ENFORCE"):
            alert, sim = _evidence(tenant_a)
            c = tenant_a.post("/ai/containment", {"action": "route_to_manual_review", "agent_ref": AGENT, "alert_id": alert, "simulation_id": sim,
                                                  "reason": "Have a second person see this agent's requests.", "lease_minutes": 30,
                                                  "idempotency_key": "hold-1"}).json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
            c = tenant_a.post(f"/ai/containment/{c['id']}/apply", {"expected_version": c["version"]}).json()
        assert c["status"] == "applied" and c["in_effect"] is True, c
    base, changes = d
    p = {**BASES[base], **dict(changes), "request_id": f"hold-{n}"}
    with mode(tenant_b, "SHADOW"):
        reference = tenant_b.post("/ai/decisions", p).json()
    before = _counts(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        got = tenant_a.post("/ai/decisions", p).json()
    after = _counts(tenant_a)
    mine = p["agent_ref"] == AGENT
    event(f"{'the held agent' if mine else 'another agent'}, without the hold: {reference['outcome']}")
    if mine and reference["outcome"] == "ALLOW":
        _hold_seen.add("ALLOW")
        # Nothing runs, nothing is charged, no alert; one review is opened for a second person.
        assert (got["outcome"], got["reason_codes"], got["local_effect"], got["alert_id"]) == ("REQUIRE_REVIEW", [containment.HELD], None, None), got
        assert (after["effects"], after["used"], after["alerts"]) == (before["effects"], before["used"], before["alerts"])
        assert after["reviews"] == before["reviews"] + 1 and got["review"]["status"] == "pending"
    else:
        # Every other request, of this agent or another, is decided as in the tenant without the hold: a denial keeps its own
        # reason, and a request held for its own reason keeps that reason.
        assert (got["outcome"], got["reason_codes"][0]) == (reference["outcome"], reference["reason_codes"][0]), (got, reference)
        assert got["reason_codes"] != [containment.HELD]
    assert n < 4 or "ALLOW" in _hold_seen
