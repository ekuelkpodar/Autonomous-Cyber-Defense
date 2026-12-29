"""Generated decision requests: a repeat runs nothing twice, and a request id reused for other content decides nothing.

The fields are drawn from the references the freight scenario holds plus ones it does not, so allowed, denied and
held requests all occur. Nothing here re-states the policy: the properties are about what a repeat may change.
"""
import itertools

from hypothesis import HealthCheck, event, example, given, settings
from hypothesis import strategies as st

from packages.aigov import demo
from packages.core.audit import verify_chain
from packages.core.db import rows, scalar
from tests.test_ai_governance import mode, seed

# A request starts from one of the scenario's documented cases and up to two of its fields are replaced, so most draws
# are near a real request and allowed, held and denied ones all occur.
BASES = [body for _case, body, _expected in demo.proposals()]
REPLACE = {
    "agent_ref": ["dispatch-assistant", "not-in-inventory"],
    "delegation_ref": ["grant-01", "grant-expired", "grant-none"],
    "tool_ref": ["load-board", "draft-memory", "broker-message", "shell-runner"],
    "tool_version": ["1.0", "1.1"],
    "action": ["load.read", "draft.store", "message.send", "payment.instruction_change", "contact.export"],
    "resource_ref": ["load-record-17", "customer-record-07", "rate-sheet-public", "unlabelled-notes", "no-such-record"],
    "destination_ref": ["broker-known", "broker-new", "recipient-unknown"],
    "run_id": ["run-42", "run-43"],
}
replacements = st.lists(st.sampled_from(sorted(REPLACE)).flatmap(lambda k: st.tuples(st.just(k), st.sampled_from(REPLACE[k]))), max_size=2)
drawn = st.tuples(st.integers(0, len(BASES) - 1), replacements)
CHANGE = {"resource_ref": ("load-record-17", "rate-sheet-public"), "action": ("load.read", "message.send"), "tool_version": ("1.0", "1.1")}
_example = itertools.count()


def _proposal(n: int, d) -> dict:
    base, changes = d
    return {**BASES[base], **dict(changes), "request_id": f"gen-{n}"}


def _state(t, request_id: str) -> dict:
    with t.conn() as c:
        return {"effects": scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id = :r", r=request_id),
                "all_effects": scalar(c, "SELECT count(*) FROM ai_fixture_effects"),
                "decisions": scalar(c, "SELECT count(*) FROM ai_decisions WHERE request_id = :r", r=request_id),
                "used": {r["external_id"]: r["calls_used"] for r in rows(c, "SELECT external_id, calls_used FROM ai_delegations ORDER BY 1")},
                "reviews": scalar(c, "SELECT count(*) FROM ai_reviews"), "alerts": scalar(c, "SELECT count(*) FROM alerts"),
                "audit": scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.decision'")}


@settings(max_examples=80, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(d=drawn, field=st.sampled_from(sorted(CHANGE)), gateway=st.sampled_from(["LOCAL_ENFORCE", "LOCAL_ENFORCE", "SHADOW"]))
@example(d=(3, []), field="action", gateway="LOCAL_ENFORCE")            # held for review: found a second review per repeat
@example(d=(0, []), field="resource_ref", gateway="LOCAL_ENFORCE")      # an allowed request
@example(d=(2, []), field="tool_version", gateway="LOCAL_ENFORCE")      # a denied request with an alert
@example(d=(0, []), field="resource_ref", gateway="SHADOW")             # "would allow": nothing runs, nothing is charged
@example(d=(3, []), field="action", gateway="SHADOW")
def test_a_repeated_request_runs_nothing_twice_and_a_reused_id_decides_nothing(tenant_a, d, field, gateway):
    n = next(_example)
    if n == 0:
        seed(tenant_a, gateway="OBSERVE")
    p = _proposal(n, d)
    start = _state(tenant_a, p["request_id"])
    with mode(tenant_a, gateway):
        first = tenant_a.post("/ai/decisions", p)
        assert first.status_code == 200, first.text
        first = first.json()
        after_first = _state(tenant_a, p["request_id"])
        again = tenant_a.post("/ai/decisions", p).json()
        after_again = _state(tenant_a, p["request_id"])
        other = {**p, field: next(v for v in CHANGE[field] if v != p[field])}
        reused = tenant_a.post("/ai/decisions", other)
        after_reused = _state(tenant_a, p["request_id"])
    event(f"outcome: {first['outcome']}")
    event(f"mode: {gateway}")
    # Only the enforcing mode runs the demo tool and uses the budget; SHADOW says what would have been decided.
    allowed = first["outcome"] == "ALLOW" and gateway == "LOCAL_ENFORCE"
    assert first["what_happened"].startswith("would ") == (gateway == "SHADOW")
    # The demo tool ran exactly when the request was allowed, and the budget moved by exactly that one call.
    assert after_first["effects"] == int(allowed) and (first["local_effect"] is not None) == allowed
    assert after_first["all_effects"] - start["all_effects"] == int(allowed)
    assert sum(after_first["used"].values()) - sum(start["used"].values()) == int(allowed)
    # A repeat is decided again with the same outcome and changes nothing but its own decision record.
    assert again["outcome"] == first["outcome"], (first, again)
    assert after_again == {**after_first, "decisions": after_first["decisions"] + 1, "audit": after_first["audit"] + 1}
    assert after_first["audit"] == start["audit"] + 1                       # one audit entry per decision, none for a refusal
    # The same id for another request is refused and leaves nothing at all.
    assert reused.status_code == 409 and reused.json()["error"]["code"] == "request_id_reused"
    assert after_reused == after_again
    # Whatever was drawn so far, the tenant's audit chain still verifies from its first entry.
    with tenant_a.conn() as c:
        checked = verify_chain(c)
    assert checked["ok"] is True, checked
