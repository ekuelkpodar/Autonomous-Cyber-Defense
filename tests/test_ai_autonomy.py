"""The autonomy table and the properties the directive asks for (sections 25 and 33): each input can only lower what
the platform may do by itself, the two highest levels do not exist, and no fact lets a contained agent be allowed."""
import dataclasses
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from packages.aigov import autonomy, containment
from packages.aigov import decide as D
from tests.test_ai_containment import AGENT, _evidence
from tests.test_ai_governance import mode, seed

pytestmark = pytest.mark.security
EVIDENCE = list(autonomy.EVIDENCE)                    # strongest first
MODE_ORDER = ["LOCAL_ENFORCE", "SHADOW", "OBSERVE"]   # most enforcing first
SAFETY = ["standard", "ot", "safety_critical"]
rank = autonomy.ORDER.index
anything = st.one_of(st.sampled_from(EVIDENCE + MODE_ORDER + SAFETY), st.text(max_size=12))


@given(e=anything, m=anything, s=anything)
def test_no_input_reaches_a_level_that_does_not_exist_and_an_unknown_input_is_the_most_restrictive(e, m, s):
    c = autonomy.ceiling(e, m, s)
    assert rank(c["level"]) <= rank(autonomy.MAX_AVAILABLE) and autonomy.LEVELS[c["level"]]["available"]
    if m not in autonomy.MODES:
        assert c["level"] == "A0"
    if s not in autonomy.SAFETY or e not in autonomy.EVIDENCE:
        assert rank(c["level"]) <= rank("A1")
    if c["level"] != autonomy.MAX_AVAILABLE:
        assert c["caps"]                                                   # every level below the top says why


@given(i=st.integers(0, len(EVIDENCE) - 1), j=st.integers(0, len(EVIDENCE) - 1), m=st.sampled_from(MODE_ORDER), s=st.sampled_from(SAFETY))
def test_weaker_evidence_never_allows_more(i, j, m, s):
    strong, weak = sorted((i, j))
    assert rank(autonomy.ceiling(EVIDENCE[weak], m, s)["level"]) <= rank(autonomy.ceiling(EVIDENCE[strong], m, s)["level"])


@given(e=st.sampled_from(EVIDENCE), i=st.integers(0, 2), j=st.integers(0, 2), s=st.sampled_from(SAFETY), s2=st.sampled_from(SAFETY))
def test_a_less_enforcing_mode_or_a_protected_asset_never_allows_more(e, i, j, s, s2):
    more, less = sorted((i, j))
    assert rank(autonomy.ceiling(e, MODE_ORDER[less], s)["level"]) <= rank(autonomy.ceiling(e, MODE_ORDER[more], s)["level"])
    assert rank(autonomy.ceiling(e, MODE_ORDER[i], s2)["level"]) <= rank(autonomy.ceiling(e, MODE_ORDER[i], "standard")["level"])
    for protected in ("ot", "safety_critical"):
        assert rank(autonomy.ceiling(e, MODE_ORDER[i], protected)["level"]) <= rank("A1")
        assert not any(autonomy.allows(a, e, MODE_ORDER[i], protected)[0] for a in autonomy.ACTION_LEVEL)


def test_the_table_names_what_does_not_exist_and_matches_the_implemented_actions():
    t = autonomy.table()
    assert [x["id"] for x in t["levels"]] == ["A0", "A1", "A2", "A3", "A4", "A5", "A6"] and t["highest_available"] == "A4"
    assert [x["id"] for x in t["levels"] if not x["available"]] == ["A5", "A6"] and all(x["reason"] for x in t["levels"] if not x["available"])
    assert set(autonomy.ACTION_LEVEL) == {a["id"] for a in containment.ACTIONS if a["implemented"]}       # no action without a level, none extra
    assert autonomy.allows("pause_agent", "policy_denial", "LOCAL_ENFORCE", "standard")[0] is True
    assert autonomy.allows("pause_agent", "anomaly", "LOCAL_ENFORCE", "standard")[0] is False            # an anomaly supports no containment
    assert autonomy.allows("pause_agent", "rule_finding", "LOCAL_ENFORCE", "standard")[0] is False
    assert autonomy.allows("pause_agent", "policy_denial", "SHADOW", "standard")[0] is False
    assert autonomy.allows("delete_agent", "policy_denial", "LOCAL_ENFORCE", "standard")[0] is False     # not in the table: never


# ---- the decision: nothing lets a contained agent through, and an allow always rests on a grant in force ----
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
CLASSES = ["public", "internal", "confidential", "restricted"]


@st.composite
def facts(draw):
    grant = D.Grant(ref="g", agent_ref=draw(st.sampled_from(["a", "b"])), task_ref=draw(st.sampled_from(["t", "u"])),
                    allowed_actions=frozenset(draw(st.sets(st.sampled_from(["load.read", "message.send", "policy.write"])))),
                    allowed_tools=frozenset(draw(st.sets(st.sampled_from(["x", "y"])))), resource_refs=frozenset(draw(st.sets(st.sampled_from(["r", "q"])))),
                    destination_refs=frozenset(draw(st.sets(st.sampled_from(["d", "e"])))), classification_ceiling=draw(st.sampled_from(CLASSES)),
                    starts_at=NOW - timedelta(hours=draw(st.integers(-1, 2))), expires_at=NOW + timedelta(hours=draw(st.integers(-1, 2))),
                    revoked_at=draw(st.sampled_from([None, NOW - timedelta(minutes=5)])), max_depth=draw(st.integers(1, 3)),
                    budget_calls=draw(st.integers(0, 3)), calls_used=draw(st.integers(0, 3)))
    action = draw(st.sampled_from(["load.read", "message.send", "policy.write", "permission.grant_self"]))
    return D.Facts(
        now=NOW, action=action, task_ref=draw(st.sampled_from(["t", "u", None])),
        agent=draw(st.sampled_from([None, {"external_id": "a", "status": "active", "approval_state": "approved", "model_version": "m"},
                                    {"external_id": "a", "status": "retired", "approval_state": "approved", "model_version": "m"},
                                    {"external_id": "a", "status": "active", "approval_state": "pending", "model_version": "m"}])),
        reported_model_version=draw(st.sampled_from(["m", "other", None])),
        tool=draw(st.sampled_from([None, {"external_id": "x", "tool_version": "1", "status": "approved", "actions": ["load.read", "message.send"],
                                          "manifest_sha256": "0" * 64},
                                   {"external_id": "x", "tool_version": "1", "status": "pending", "actions": ["load.read"], "manifest_sha256": "0" * 64}])),
        tool_version_known=draw(st.booleans()), reported_manifest_sha256=draw(st.sampled_from(["0" * 64, "1" * 64, None])),
        grant=draw(st.sampled_from([None, grant])), grant_cycle=draw(st.booleans()),
        resource=draw(st.sampled_from([None, *({"ref": "r", "classification": c} for c in CLASSES)])), resource_requested=draw(st.booleans()),
        destination=draw(st.sampled_from([None, *({"ref": "d", "status": s, "max_classification": c} for s in ("approved", "pending") for c in CLASSES)])),
        destination_requested=draw(st.booleans()), approved_review=draw(st.booleans()),
        agent_paused=draw(st.booleans()), delegation_suspended=draw(st.booleans()), tool_blocked=draw(st.booleans()),
        agent_held_for_review=draw(st.booleans()))


@settings(max_examples=600, deadline=None)
@given(f=facts())
def test_no_combination_of_facts_allows_a_contained_prohibited_or_unauthorized_request(f):
    out = D.decide(f)
    assert out.outcome in ("ALLOW", "DENY", "REQUIRE_REVIEW") and out.reason_codes
    assert D.decide(f) == out                                                        # deterministic
    if f.agent_paused or f.delegation_suspended or f.tool_blocked:
        assert out.outcome == "DENY"                                                 # a review does not release a contained request either
    if f.action in D.PROHIBITED_ACTIONS:
        assert out.outcome == "DENY"
    if out.outcome == "ALLOW":
        g = f.grant
        assert f.agent and f.agent["status"] == "active" and f.agent["approval_state"] == "approved"
        assert f.tool and f.tool["status"] == "approved" and f.action in f.tool["actions"]
        assert g is not None and not f.grant_cycle and g.revoked_at is None and g.starts_at <= f.now < g.expires_at
        assert f.action in g.allowed_actions and g.agent_ref == f.agent["external_id"]


@settings(max_examples=300, deadline=None)
@given(f=facts())
def test_containing_can_only_turn_an_outcome_into_a_denial(f):
    none = {"agent_paused": False, "delegation_suspended": False, "tool_blocked": False, "agent_held_for_review": False}
    free = D.decide(dataclasses.replace(f, **none))
    # The softer one: an allowed request waits for a second person unless one already approved it; everything else is as before.
    soft = D.decide(dataclasses.replace(f, **{**none, "agent_held_for_review": True}))
    if free.outcome == "ALLOW" and not f.approved_review:
        assert (soft.outcome, soft.reason_codes, soft.effective) == ("REQUIRE_REVIEW", ("held_for_review_by_containment",), free.effective)
    elif free.outcome == "ALLOW":
        assert soft.outcome == "ALLOW" and soft.reason_codes == ("approved_after_review",)
    else:
        assert soft == free
    # With a harder containment as well, the request is denied: the hold never softens one.
    assert D.decide(dataclasses.replace(f, **{**none, "agent_held_for_review": True, "agent_paused": True})).outcome == "DENY"
    for change in ({"agent_paused": True}, {"delegation_suspended": True}, {"tool_blocked": True}):
        held = D.decide(dataclasses.replace(f, **{**none, **change}))
        assert held.outcome == "DENY" or held == free                                # never a new allow, never a new review


# ---- the table is what containment asks ----
def test_an_agent_on_a_protected_asset_cannot_be_contained_and_a_reclassified_one_cannot_have_a_pause_applied(tenant_a):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    body = {"action": "pause_agent", "agent_ref": AGENT, "alert_id": alert, "simulation_id": sim, "reason": "Autonomy check.", "lease_minutes": 15}

    def classify(value):
        with tenant_a.conn() as c:
            c.exec_driver_sql("UPDATE assets SET safety_class = %s WHERE id = (SELECT asset_id FROM ai_agents WHERE external_id = %s)", (value, AGENT))

    seen = tenant_a.get(f"/ai/autonomy?agent_ref={AGENT}").json()
    assert seen["agent"]["level"] == "A2" and "OBSERVE" in seen["agent"]["caps"][0]             # the test gateway observes by default
    for protected in ("ot", "safety_critical"):
        classify(protected)
        r = tenant_a.post("/ai/containment", {**body, "idempotency_key": f"au-{protected}"})
        assert r.status_code == 409 and r.json()["error"]["code"] == "autonomy_ceiling" and "observation only" in r.json()["error"]["message"]
        assert tenant_a.get(f"/ai/autonomy?agent_ref={AGENT}").json()["agent"]["level"] == "A1"
    with tenant_a.conn() as c:
        assert c.exec_driver_sql("SELECT count(*) FROM ai_containments").scalar() == 0
    classify("standard")
    c1 = tenant_a.post("/ai/containment", {**body, "idempotency_key": "au-ok"}).json()
    c1 = tenant_a.post(f"/ai/containment/{c1['id']}/decision", {"decision": "approve", "expected_version": c1["version"]}, role="approver").json()
    classify("ot")                                                                              # reclassified after it was authorized
    with mode(tenant_a, "LOCAL_ENFORCE"):
        r = tenant_a.post(f"/ai/containment/{c1['id']}/apply", {"expected_version": c1["version"]})
        assert r.status_code == 409 and r.json()["error"]["code"] == "autonomy_ceiling"
        assert tenant_a.get("/ai/containment").json()["in_effect"] == 0
        classify("standard")
        assert tenant_a.get(f"/ai/autonomy?agent_ref={AGENT}").json()["agent"]["level"] == "A4"
        assert tenant_a.post(f"/ai/containment/{c1['id']}/apply", {"expected_version": c1["version"]}).json()["in_effect"] is True
    assert tenant_a.get("/ai/autonomy?agent_ref=no-such-agent").status_code == 404
    assert tenant_a.get("/ai/autonomy").json()["highest_available"] == "A4"
