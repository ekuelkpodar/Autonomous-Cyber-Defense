"""What-if over the declared AI inventory: hand-calculated cases first, then the stored runs and snapshots."""
from datetime import UTC, datetime, timedelta

import pytest

from packages.aigov import demo, whatif
from packages.aigov.service import AiError
from packages.core.db import rows, scalar

AT = datetime(2026, 6, 1, 12, tzinfo=UTC)


def agent(ref, identity=None, asset=None, status="active", approval="approved"):
    return {"ref": ref, "status": status, "approval_state": approval, "identity_ref": identity, "asset_ref": asset}


def deleg(ref, agent_ref, task, parent=None, tools=(), dests=(), delegator=None, revoked=False, hours=24):
    return {"ref": ref, "agent_ref": agent_ref, "parent_ref": parent, "task_ref": task, "allowed_tools": sorted(tools),
            "destination_refs": sorted(dests), "delegator_identity_ref": delegator, "revoked": revoked,
            "starts_at": (AT - timedelta(hours=1)).isoformat(), "expires_at": (AT + timedelta(hours=hours)).isoformat()}


def snap(agents, delegations, tools=(), dests=(), identities=(), asset_services=()):
    return {"agents": list(agents), "delegations": list(delegations),
            "tools": [{"ref": t, "approved": True, "versions": 1} for t in tools],
            "destinations": [{"ref": d, "status": "approved", "max_classification": "internal"} for d in dests],
            "identities": [{"ref": i, "status": "active"} for i in identities],
            "asset_services": [{"asset_ref": a, "service_ref": s} for a, s in asset_services]}


def states(out):
    return {t["task"]: t["state"] for t in out["tasks"]}


def test_chain_revoking_the_first_delegation_takes_every_one_that_narrows_it():
    s = snap([agent("a")], [deleg("d1", "a", "t1"), deleg("d2", "a", "t2", parent="d1"), deleg("d3", "a", "t3", parent="d2")])
    out = whatif.evaluate(s, AT, {"kind": "revoked_delegation", "ref": "d1"})
    assert out["baseline"]["usable_delegations"] == 3
    assert out["scenario_result"]["delegations_lost"] == {"d1": "revoked", "d2": "parent_not_usable", "d3": "parent_not_usable"}
    assert states(out) == {"t1": "unmet", "t2": "unmet", "t3": "unmet"} and out["scenario_result"]["tasks"]["unmet"] == 3
    # Direction: losing the last link takes nothing above it.
    low = whatif.evaluate(s, AT, {"kind": "revoked_delegation", "ref": "d3"})
    assert states(low) == {"t1": "met", "t2": "met", "t3": "unmet"}


def test_diamond_a_shared_parent_is_counted_once():
    s = snap([agent("a", asset="host-1"), agent("b", asset="host-1")],
             [deleg("root", "a", "plan"), deleg("left", "a", "ship", parent="root"), deleg("right", "b", "ship", parent="root")],
             asset_services=[("host-1", "svc-dispatch")])
    out = whatif.evaluate(s, AT, {"kind": "revoked_delegation", "ref": "root"})
    assert states(out) == {"plan": "unmet", "ship": "unmet"}
    assert out["scenario_result"]["tasks"] == {"met": 0, "degraded": 0, "unmet": 2, "unmet_in_baseline": 0}
    shared = out["services_supported_by_assets_hosting_affected_agents"]
    assert shared["count"] == 1 and shared["services"] == ["svc-dispatch"] and shared["impact"] == "unknown"   # two agents, one service


def test_cycle_terminates_and_neither_delegation_is_usable():
    s = snap([agent("a")], [deleg("x", "a", "t", parent="y"), deleg("y", "a", "t", parent="x"), deleg("z", "a", "other")])
    out = whatif.evaluate(s, AT, {"kind": "revoked_delegation", "ref": "z"})
    assert out["baseline"]["unusable"] == {"x": "delegation_cycle", "y": "delegation_cycle"}
    assert states(out) == {"other": "unmet", "t": "unmet_in_baseline"}


def test_isolated_agent_affects_nothing():
    s = snap([agent("a"), agent("alone")], [deleg("d", "a", "t")])
    out = whatif.evaluate(s, AT, {"kind": "paused_agent", "ref": "alone"})
    assert states(out) == {"t": "met"} and out["scenario_result"]["delegations_lost"] == {}
    assert out["services_supported_by_assets_hosting_affected_agents"]["count"] == 0


def test_redundant_pair_keeps_the_task_met_under_a_single_loss_and_says_what_was_lost():
    s = snap([agent("a"), agent("b")],
             [deleg("da", "a", "t", tools=["lookup", "notify"]), deleg("db", "b", "t", tools=["lookup"])], tools=["lookup", "notify"])
    one = whatif.evaluate(s, AT, {"kind": "paused_agent", "ref": "b"})
    assert states(one) == {"t": "met"} and one["tasks"][0]["usable_after"] == 1
    other = whatif.evaluate(s, AT, {"kind": "paused_agent", "ref": "a"})
    assert states(other) == {"t": "degraded"} and other["tasks"][0]["lost_tools"] == ["notify"]
    single = snap([agent("a")], [deleg("da", "a", "t")])
    assert states(whatif.evaluate(single, AT, {"kind": "paused_agent", "ref": "a"})) == {"t": "unmet"}


def test_identity_destination_tool_and_validity_are_each_applied():
    s = snap([agent("a", identity="svc-a")], [deleg("d", "a", "t", tools=["lookup"], dests=["portal"], delegator="alice"),
                                              deleg("old", "a", "past", hours=-1)],
             tools=["lookup"], dests=["portal"], identities=["svc-a", "alice"])
    assert whatif.evaluate(s, AT, {"kind": "identity_unavailable", "ref": "svc-a"})["scenario_result"]["delegations_lost"] == {
        "d": "agent_identity_not_available"}
    assert whatif.evaluate(s, AT, {"kind": "identity_unavailable", "ref": "alice"})["scenario_result"]["delegations_lost"] == {
        "d": "delegator_not_available"}
    out = whatif.evaluate(s, AT, {"kind": "destination_unavailable", "ref": "portal"})
    assert states(out)["t"] == "degraded" and out["tasks"][1]["lost_destinations"] == ["portal"]
    assert states(whatif.evaluate(s, AT, {"kind": "tool_unavailable", "ref": "lookup"}))["t"] == "degraded"
    assert out["baseline"]["unusable"] == {"old": "outside_validity"} and states(out)["past"] == "unmet_in_baseline"
    assert out["estimated_recovery"] is None and len(out["unknowns"]) == 4 and "not a prediction" in out["kind_of_result"]
    # The same input gives the same output, and what is not modelled is refused, not approximated.
    assert out == whatif.evaluate(s, AT, {"kind": "destination_unavailable", "ref": "portal"})
    for bad, code in (({"kind": "stale_retrieval_index", "ref": "x"}, "scenario_not_modelled"),
                      ({"kind": "paused_agent", "ref": "nobody"}, "unknown_reference")):
        with pytest.raises(AiError) as e:
            whatif.evaluate(s, AT, bad)
        assert e.value.code == code


def test_diff_reports_added_removed_and_changed_by_reference():
    a = snap([agent("a"), agent("gone")], [deleg("d", "a", "t")])
    b = snap([agent("a", status="paused"), agent("new")], [deleg("d", "a", "t")])
    d = whatif.diff(a, b)
    assert d["agents"] == {"added": ["new"], "removed": ["gone"], "changed": [{"ref": "a", "fields": ["status"]}]}
    assert d["delegations"] == {"added": [], "removed": [], "changed": []}


def seed(t):
    with t.conn() as c:
        demo.seed_freight(c, t.id, t.users["analyst"], "SHADOW")
        return rows(c, "SELECT id, external_id FROM ai_delegations ORDER BY external_id")


def test_snapshots_are_retained_on_request_compared_and_never_reconstructed(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    delegations = seed(tenant_a)
    early = tenant_a.get("/ai/dependencies", params={"as_of": "2020-01-01T00:00:00Z"}).json()
    assert early["available"] is False and "cannot be reconstructed" in early["reason"]
    now = tenant_a.get("/ai/dependencies").json()
    assert now["available"] and now["source"] == "current records" and now["counts"]["delegations"] == len(delegations)
    assert "pending_messages" in now["graph_projection"]
    assert "purpose" not in str(now["content"]) and tenant_a.post("/ai/snapshots", {"label": "before"}, role="viewer").status_code == 403
    first = tenant_a.post("/ai/snapshots", {"label": "before"}, role="analyst")
    assert first.status_code == 201 and first.json()["digest"] == now["digest"]
    assert tenant_a.post("/ai/snapshots", {"label": "before"}, role="analyst").json()["error"]["code"] == "label_in_use"
    assert tenant_a.post(f"/ai/delegations/{delegations[0]['id']}/revoke", {}, role="tenant_admin").status_code == 200
    second = tenant_a.post("/ai/snapshots", {"label": "after"}, role="analyst").json()
    cmp = tenant_a.get("/ai/snapshots/compare", params={"a": first.json()["id"], "b": second["id"]}).json()
    assert cmp["identical"] is False
    assert cmp["differences"]["delegations"]["changed"] == [{"ref": delegations[0]["external_id"], "fields": ["revoked"]}]
    held = tenant_a.get("/ai/dependencies", params={"as_of": datetime.now(UTC).isoformat()}).json()
    assert held["source"] == "retained snapshot" and held["label"] == "after" and "not necessarily" in held["note"]
    # Another tenant sees neither snapshot, and the tables accept no change.
    assert tenant_b.get("/ai/snapshots").json()["items"] == []
    assert tenant_b.get("/ai/snapshots/compare", params={"a": first.json()["id"], "b": second["id"]}).status_code == 404
    with tenant_a.conn() as c:
        with pytest.raises(Exception, match="permission denied"):
            c.exec_driver_sql("UPDATE ai_snapshots SET label = 'x'")


def test_a_what_if_is_stored_reproducible_and_changes_nothing(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    delegations = seed(tenant_a)
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("alerts", "ai_decisions", "ai_events", "action_plans")}
        revoked = scalar(c, "SELECT count(*) FROM ai_delegations WHERE revoked_at IS NOT NULL")
        agent_ref = scalar(c, "SELECT external_id FROM ai_agents ORDER BY external_id LIMIT 1")
    snap_id = tenant_a.post("/ai/snapshots", {"label": "demo"}, role="analyst").json()["id"]
    body = {"scenario": {"kind": "paused_agent", "ref": agent_ref}, "snapshot_id": snap_id}
    assert tenant_a.post("/ai/simulations", body, role="viewer").status_code == 403
    one = tenant_a.post("/ai/simulations", body, role="analyst")
    assert one.status_code == 201, one.text
    out = one.json()
    assert out["model_version"] == whatif.MODEL_VERSION and out["snapshot_version"] == whatif.AI_SNAPSHOT_VERSION
    assert out["seed"] is None and out["estimated_recovery"] is None and out["unknowns"]
    assert out["scenario_result"]["tasks"]["unmet"] + out["scenario_result"]["tasks"]["degraded"] >= 1
    again = tenant_a.post("/ai/simulations", body, role="analyst").json()
    same = lambda r: {k: v for k, v in r.items() if k not in ("id", "created_at")}     # noqa: E731
    assert same(again) == same(out)
    listed = tenant_a.get("/ai/simulations").json()["items"]
    assert len(listed) == 2 and listed[0]["snapshot_digest"] == out["snapshot_digest"]
    bad = tenant_a.post("/ai/simulations", {"scenario": {"kind": "stale_retrieval_index", "ref": "x"}}, role="analyst")
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "scenario_not_modelled"
    assert tenant_a.post("/ai/simulations", {"scenario": {"kind": "delete_agent", "ref": "x"}}, role="analyst").status_code == 422
    with tenant_a.conn() as c:
        assert before == {t: scalar(c, f"SELECT count(*) FROM {t}") for t in before}
        assert revoked == scalar(c, "SELECT count(*) FROM ai_delegations WHERE revoked_at IS NOT NULL")
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.simulation.run'") == 2
    assert tenant_b.get("/ai/simulations").json()["items"] == []
    assert tenant_b.post("/ai/simulations", body, role="analyst").status_code in (404, 422)
    assert len(delegations) >= 1


def test_a_replaced_or_revoked_grant_stays_readable_in_its_history(tenant_a, tenant_b):
    import time
    tenant_a.seed()
    tenant_b.seed()
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        did = str(scalar(c, "SELECT id FROM ai_delegations WHERE external_id = 'grant-01'"))
        assert scalar(c, "SELECT count(*) FROM ai_delegation_revisions") == scalar(c, "SELECT count(*) FROM ai_delegations")
        # Importing the same inventory again changes nothing, so no revision is added.
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        assert scalar(c, "SELECT count(*) FROM ai_delegation_revisions WHERE delegation_id = CAST(:i AS uuid)", i=did) == 1
    first = tenant_a.get(f"/ai/delegations/{did}/history").json()
    assert [r["change"] for r in first["revisions"]] == ["recorded"] and "purpose" not in first["revisions"][0]["state"]
    tools_before = first["revisions"][0]["state"]["allowed_tools"]
    time.sleep(0.05)
    between = datetime.now(UTC)
    time.sleep(0.05)
    with tenant_a.conn() as c:                       # the same grant imported again with one tool fewer
        from packages.aigov import service
        from packages.aigov.contracts import AiInventoryImport
        inv = demo.inventory(demo.anchor(c))
        grant = next(g for g in inv["delegations"] if g["external_id"] == "grant-01")
        grant["allowed_tools"] = grant["allowed_tools"][:-1]
        service.import_inventory(c, tenant_a.id, tenant_a.users["analyst"],
                                 AiInventoryImport.model_validate({"data_label": "synthetic", "delegations": [grant]}))
    assert tenant_a.post(f"/ai/delegations/{did}/revoke", {}, role="tenant_admin").status_code == 200
    assert tenant_a.post(f"/ai/delegations/{did}/revoke", {}, role="tenant_admin").status_code == 200      # again: no new row
    hist = tenant_a.get(f"/ai/delegations/{did}/history").json()["revisions"]
    assert [(r["change"], r["changed_fields"]) for r in hist] == [("recorded", []), ("changed", ["allowed_tools"]), ("revoked", ["revoked"])]
    assert hist[0]["state"]["allowed_tools"] == tools_before and len(hist[1]["state"]["allowed_tools"]) == len(tools_before) - 1
    # As of a moment before the change, the earlier limits are what is shown, even with no snapshot kept.
    then = tenant_a.get("/ai/dependencies", params={"as_of": between.isoformat()}).json()
    was = next(d for d in then["delegations_as_recorded_then"] if d["external_id"] == "grant-01")
    assert then["available"] is False and was["state"]["allowed_tools"] == tools_before and was["state"]["revoked"] is False
    assert "agents, tools and identities do not" in then["history_note"]
    # Append-only, and invisible to another tenant.
    assert tenant_b.get(f"/ai/delegations/{did}/history").status_code == 404
    with tenant_a.conn() as c:
        with pytest.raises(Exception, match="permission denied"):
            c.exec_driver_sql("UPDATE ai_delegation_revisions SET change = 'recorded'")
    with tenant_a.conn() as c:
        with pytest.raises(Exception, match="permission denied"):
            c.exec_driver_sql("DELETE FROM ai_delegation_revisions")


def test_the_overview_counts_stored_rows_with_denominators_and_names_what_waits(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    empty = tenant_b.get("/ai/overview").json()
    assert empty["counts"]["agents"] == {"usable": 0, "of": 0, "never_reported": 0, "synthetic": 0, "view": "inventory"}
    assert empty["counts"]["decisions"]["counted"] == 0 and [a["what"] for a in empty["needs_attention"]] == ["No collector has sent an event"]
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
        agents = scalar(c, "SELECT count(*) FROM ai_agents")
        usable = scalar(c, "SELECT count(*) FROM ai_agents WHERE approval_state = 'approved' AND status = 'active'")
        decisions = scalar(c, "SELECT count(*) FROM ai_decisions")
        pending = scalar(c, "SELECT count(*) FROM ai_reviews WHERE status = 'pending' AND expires_at > now()")
    o = tenant_a.get("/ai/overview", role="viewer").json()
    assert o["counts"]["agents"]["of"] == agents and o["counts"]["agents"]["usable"] == usable and o["counts"]["agents"]["synthetic"] == agents
    d = o["counts"]["decisions"]
    assert d["counted"] == decisions == sum(x["count"] for x in d["by_outcome"]) and d["cap_reached"] is False and decisions > 0
    assert {x["wording"] for x in d["by_outcome"]} <= {"would allow", "would deny", "would ask for review"}      # SHADOW: never "denied"
    assert o["counts"]["reviews"]["pending"] == pending
    assert all(a["view"] in {"response", "governance", "inventory", "cloud"} and a["why"] for a in o["needs_attention"])
    assert any("Cost" in x for x in o["not_shown"]) and "prevents nothing" in o["note"]
    assert tenant_b.get("/ai/overview").json()["counts"]["agents"]["of"] == 0


def test_a_long_chain_is_not_usable_and_does_not_exhaust_the_stack():
    from packages.aigov import decide
    assert whatif.MAX_CHAIN == decide.MAX_CHAIN
    # The leaf sorts first, so the walk starts at the deep end: 1,200 delegations, each narrowing the next.
    n = 1200
    chain = [deleg(f"d{i:04d}", "a", f"t{i}", parent=f"d{i + 1:04d}" if i + 1 < n else None) for i in range(n)]
    out = whatif.baseline(snap([agent("a")], chain), AT)
    assert out["usable"] == [f"d{i:04d}" for i in range(n - whatif.MAX_CHAIN, n)]         # the root and the four below it
    assert set(out["unusable"].values()) == {"delegation_chain_too_long"}
    # A long loop is still a loop, said as one, and also without recursion.
    loop = [deleg(f"c{i:04d}", "a", "t", parent=f"c{(i + 1) % n:04d}") for i in range(n)]
    assert set(whatif.baseline(snap([agent("a")], loop), AT)["unusable"].values()) == {"delegation_cycle"}


def test_one_tool_taken_from_one_agent_leaves_the_other_agents_with_it():
    s = snap([agent("a"), agent("b")],
             [deleg("da", "a", "shared", tools=["lookup", "notify"]), deleg("db", "b", "shared", tools=["lookup"]),
              deleg("da2", "a", "alone", tools=["notify"]), deleg("da-old", "a", "past", tools=["notify"], hours=-1)],
             tools=["lookup", "notify"])
    scenario = {"kind": "agent_tool_unavailable", "ref": "lookup", "agent_ref": "a"}
    out = whatif.evaluate(s, AT, scenario)
    # No delegation stops being usable; the task both agents serve keeps the tool through b, so it stays met.
    assert out["scenario_result"]["delegations_lost"] == {} and states(out) == {"alone": "met", "past": "unmet_in_baseline", "shared": "met"}
    assert out["agent_delegations_that_name_the_tool"] == ["da"] and out["scenario"] == scenario
    # A tool only this agent holds for a task: the task is met with less, and the agent's unusable delegation is not listed.
    only = whatif.evaluate(s, AT, {**scenario, "ref": "notify"})
    assert states(only) == {"alone": "degraded", "past": "unmet_in_baseline", "shared": "degraded"}
    assert only["agent_delegations_that_name_the_tool"] == ["da", "da2"] and only["tasks"][0]["lost_tools"] == ["notify"]
    # Narrower than the tool being unavailable to everyone, and than the agent being paused.
    everyone = whatif.evaluate(s, AT, {"kind": "tool_unavailable", "ref": "lookup"})
    assert states(everyone)["shared"] == "degraded" and states(out)["shared"] == "met"
    assert states(whatif.evaluate(s, AT, {"kind": "paused_agent", "ref": "a"}))["alone"] == "unmet"
    assert any("Only the named agent's delegations" in a for a in out["assumptions"])
    assert not any("Only the named agent's delegations" in a for a in everyone["assumptions"]) and "agent_ref" not in everyone["scenario"]
    assert out == whatif.evaluate(s, AT, scenario)
    for bad in ({**scenario, "ref": "no-tool"}, {**scenario, "agent_ref": "nobody"}, {"kind": "agent_tool_unavailable", "ref": "lookup"}):
        with pytest.raises(AiError) as e:
            whatif.evaluate(s, AT, bad)
        assert e.value.code == "unknown_reference"


def test_the_route_takes_an_agent_only_for_the_agent_scoped_kind(tenant_a):
    seed(tenant_a)
    ask = lambda **sc: tenant_a.post("/ai/simulations", {"scenario": sc})    # noqa: E731
    assert ask(kind="agent_tool_unavailable", ref="broker-message").status_code == 422
    assert ask(kind="tool_unavailable", ref="broker-message", agent_ref="dispatch-assistant").status_code == 422
    got = ask(kind="agent_tool_unavailable", ref="broker-message", agent_ref="dispatch-assistant")
    assert got.status_code == 201 and got.json()["model_version"] == whatif.MODEL_VERSION == "ai-whatif-1.2"
    assert got.json()["scenario"] == {"kind": "agent_tool_unavailable", "ref": "broker-message", "agent_ref": "dispatch-assistant"}
    listed = tenant_a.get("/ai/simulations").json()["items"][0]
    assert listed["scenario"]["agent_ref"] == "dispatch-assistant"
