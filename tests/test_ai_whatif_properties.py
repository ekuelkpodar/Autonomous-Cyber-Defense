"""Generated snapshots for the AI what-if: what must hold for any declared inventory, not only the hand-calculated cases."""
from datetime import UTC, datetime, timedelta

from hypothesis import given, settings
from hypothesis import strategies as st

from packages.aigov import whatif

AT = datetime(2026, 6, 1, 12, tzinfo=UTC)
AGENTS, TOOLS, DESTS, TASKS, IDS = ("a", "b", "c"), ("t1", "t2", "t3"), ("d1", "d2"), ("task1", "task2", "task3"), ("i1", "i2")
ORDER = {"unmet_in_baseline": -1, "met": 0, "degraded": 1, "unmet": 2}


def mostly(usual, *others):
    """The usual value about five times in six: most records are in order, so that taking one away has something to change."""
    return st.one_of(st.just(usual), st.just(usual), st.just(usual), st.just(usual), st.just(usual), st.sampled_from(others))


@st.composite
def snapshots(draw):
    agents = [{"ref": a, "status": draw(mostly("active", "suspended")),
               "approval_state": draw(mostly("approved", "pending")),
               "identity_ref": draw(mostly(None, *IDS)), "asset_ref": f"asset-{a}"} for a in AGENTS]
    n = draw(st.integers(1, 8))
    delegations = []
    for i in range(n):
        parent = draw(mostly(None, *[f"g{j}" for j in range(n)]))                        # may point at itself or form a cycle
        hours = draw(mostly(24, -1))
        delegations.append({"ref": f"g{i}", "agent_ref": draw(st.sampled_from(AGENTS)), "parent_ref": parent,
                            "task_ref": draw(st.sampled_from(TASKS)), "allowed_tools": sorted(draw(st.sets(st.sampled_from(TOOLS), min_size=1))),
                            "destination_refs": sorted(draw(st.sets(st.sampled_from(DESTS)))),
                            "delegator_identity_ref": draw(mostly(None, *IDS)), "revoked": draw(mostly(False, True)),
                            "starts_at": (AT - timedelta(hours=1)).isoformat(), "expires_at": (AT + timedelta(hours=hours)).isoformat()})
    return {"agents": agents, "delegations": delegations,
            "tools": [{"ref": t, "approved": draw(mostly(True, False)), "versions": 1} for t in TOOLS],
            "destinations": [{"ref": d, "status": draw(mostly("approved", "pending")), "max_classification": "internal"}
                             for d in DESTS],
            "identities": [{"ref": i, "status": draw(mostly("active", "disabled"))} for i in IDS],
            "asset_services": [{"asset_ref": f"asset-{a}", "service_ref": "svc"} for a in AGENTS[:2]]}


def states(out):
    return {t["task"]: t["state"] for t in out["tasks"]}


@settings(max_examples=400, deadline=None)
@given(s=snapshots(), agent=st.sampled_from(AGENTS), tool=st.sampled_from(TOOLS))
def test_a_tool_taken_from_one_agent_never_costs_more_than_the_tool_for_everyone_or_the_agents_pause(s, agent, tool):
    narrow = whatif.evaluate(s, AT, {"kind": "agent_tool_unavailable", "ref": tool, "agent_ref": agent})
    everyone = whatif.evaluate(s, AT, {"kind": "tool_unavailable", "ref": tool})
    paused = whatif.evaluate(s, AT, {"kind": "paused_agent", "ref": agent})
    assert narrow == whatif.evaluate(s, AT, {"kind": "agent_tool_unavailable", "ref": tool, "agent_ref": agent})      # the same input, the same output
    assert narrow["scenario_result"]["delegations_lost"] == {}                                    # it makes no delegation unusable
    for task, state in states(narrow).items():
        assert state in ("met", "degraded", "unmet_in_baseline")                                  # and so leaves no task unmet
        assert ORDER[state] <= ORDER[states(everyone)[task]] and ORDER[state] <= ORDER[states(paused)[task]], (task, state)
    lost = {t["task"]: set(t["lost_tools"]) for t in narrow["tasks"]}
    assert all(v <= {tool} for v in lost.values())                                                # nothing but that tool is lost
    assert all(set(t["lost_tools"]) <= set(e["lost_tools"]) for t, e in zip(narrow["tasks"], everyone["tasks"], strict=True))
    # What the agent itself loses: exactly its usable delegations that name the tool. With none, no task changes.
    usable = set(whatif.baseline(s, AT)["usable"])
    own = sorted(d["ref"] for d in s["delegations"] if d["agent_ref"] == agent and tool in d["allowed_tools"] and d["ref"] in usable)
    assert narrow["agent_delegations_that_name_the_tool"] == own
    if not own:
        assert all(state in ("met", "unmet_in_baseline") for state in states(narrow).values())


@settings(max_examples=300, deadline=None)
@given(s=snapshots(), kind=st.sampled_from(sorted(whatif.SCENARIOS)), pick=st.integers(0, 7))
def test_taking_one_record_away_never_makes_anything_usable_and_the_baseline_is_not_touched(s, kind, pick):
    group = s[whatif.SCENARIOS[kind]]
    ref = group[pick % len(group)]["ref"]
    before = whatif.baseline(s, AT)
    out = whatif.evaluate(s, AT, {"kind": kind, "ref": ref})
    assert whatif.baseline(s, AT) == before                                                       # pure: the snapshot was not changed
    assert out["scenario_result"]["usable_delegations"] <= out["baseline"]["usable_delegations"] == len(before["usable"])
    assert set(out["scenario_result"]["delegations_lost"]) <= set(before["usable"])
    for t in out["tasks"]:
        assert t["usable_after"] <= t["usable_before"]
        assert (t["state"] == "unmet_in_baseline") == (t["usable_before"] == 0)
        assert (t["state"] == "unmet") == (t["usable_before"] > 0 and t["usable_after"] == 0)
    assert sum(out["scenario_result"]["tasks"].values()) == len(out["tasks"])
    assert out["estimated_recovery"] is None and out["services_supported_by_assets_hosting_affected_agents"]["impact"] == "unknown"
