"""Local, reversible containment of an AI agent: propose, authorize, pause, release, verify (directive of 2026-12-29)."""
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.exc import IntegrityError

from packages.aigov import containment, demo, response, service
from packages.aigov import decide as D
from packages.aigov.contracts import ProposalIn
from packages.core.audit import verify_chain
from packages.core.db import execute, rows, scalar
from tests.test_ai_governance import mode, proposal, seed

pytestmark = pytest.mark.security
AGENT = "dispatch-assistant"


def _evidence(t):
    """The alert of the denied request req-7 and a stored what-if of pausing the agent."""
    with t.conn() as c:
        alert = scalar(c, "SELECT alert_id FROM ai_decisions WHERE request_id = 'req-7' AND alert_id IS NOT NULL")
    sim = t.post("/ai/simulations", {"scenario": {"kind": "paused_agent", "ref": AGENT}})
    assert sim.status_code == 201, sim.text
    return str(alert), sim.json()["id"]


def _body(alert, sim, key="c-1", **over):
    return {"action": "pause_agent", "agent_ref": AGENT, "alert_id": alert, "simulation_id": sim, "reason": "Denied request to an unapproved "
            "recipient; pause while the delegation is reviewed.", "lease_minutes": 30, "idempotency_key": key, **over}


def _ask(t, req, **kw):
    return t.post("/ai/decisions", proposal("req-1", request_id=req), **kw).json()


def test_a_pause_is_proposed_authorized_applied_released_and_verified_and_changes_only_decisions(tenant_a, tenant_b):
    seed(tenant_a)
    seed(tenant_b)
    alert, sim = _evidence(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        assert _ask(tenant_a, "before-1")["outcome"] == "ALLOW"
        made = tenant_a.post("/ai/containment", _body(alert, sim))
        assert made.status_code == 201, made.text
        c = made.json()
        assert (c["status"], c["in_effect"], c["external_effect"]) == ("proposed", False, "none")
        assert tenant_a.post("/ai/containment", _body(alert, sim)).json()["id"] == c["id"]               # the same key and content: the same record
        assert tenant_a.post("/ai/containment", _body(alert, sim, lease_minutes=60)).status_code == 409    # the same key, other content
        assert tenant_a.post("/ai/containment", _body(alert, sim, key="c-2")).json()["error"]["code"] == "containment_open"
        step = lambda v: {"expected_version": v}  # noqa: E731
        url = f"/ai/containment/{c['id']}"
        # Not before it is authorized, not by the proposer, not by a role without the permission.
        assert tenant_a.post(url + "/apply", step(1)).status_code == 409
        assert tenant_a.post(url + "/decision", {"decision": "approve", "expected_version": 1}, role="analyst").status_code == 403
        with tenant_a.conn() as conn:
            with pytest.raises(containment.ContainmentError) as own:
                containment.decide(conn, tenant_a.id, tenant_a.users["analyst"], c["id"], "approve", None, 1)
            assert own.value.code == "own_proposal"
        assert _ask(tenant_a, "before-2")["outcome"] == "ALLOW"                                          # a proposal pauses nothing
        ok = tenant_a.post(url + "/decision", {"decision": "approve", "comment": "ok", "expected_version": 1}, role="approver").json()
        assert ok["status"] == "authorized" and _ask(tenant_a, "before-3")["outcome"] == "ALLOW"          # nor does an authorization
        assert tenant_a.post(url + "/apply", step(1)).status_code == 409                                  # a stale version
        done = tenant_a.post(url + "/apply", step(ok["version"])).json()
        assert done["status"] == "applied" and done["in_effect"] is True
        chk = done["applied_check"]
        assert chk["effect_confirmed"] is True and chk["permitted"]["reason_now"] == containment.PAUSED
        # While it is in effect every request of the agent is denied, with no demo effect and no budget used.
        with tenant_a.conn() as conn:
            used, effects, alerts = (scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'"),
                                     scalar(conn, "SELECT count(*) FROM ai_fixture_effects"), scalar(conn, "SELECT count(*) FROM alerts"))
        paused = _ask(tenant_a, "during-1")
        assert (paused["outcome"], paused["reason_codes"], paused["local_effect"]) == ("DENY", [containment.PAUSED], None)
        assert paused["policy_version"] == D.AI_POLICY_VERSION == "ai-authz-2026.12.8"
        with tenant_a.conn() as conn:
            assert used == scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'")
            assert effects == scalar(conn, "SELECT count(*) FROM ai_fixture_effects") and alerts == scalar(conn, "SELECT count(*) FROM alerts")
            agent = rows(conn, "SELECT status, approval_state FROM ai_agents WHERE external_id = :a", a=AGENT)[0]
        assert agent == {"status": "active", "approval_state": "approved"}                                # the agent's own record is untouched
        assert tenant_b.post("/ai/decisions", proposal("req-1", request_id="other-tenant")).json()["outcome"] == "ALLOW"   # another tenant's agent of the same name
        assert tenant_a.post(url + "/verify", step(done["version"]), role="approver").status_code == 409  # not while it is applied
        rel = tenant_a.post(url + "/release", step(done["version"])).json()
        assert (rel["status"], rel["release_kind"], rel["in_effect"]) == ("released", "released", False)
        assert _ask(tenant_a, "after-1")["outcome"] == "ALLOW"                                           # restored by the release itself
        # Verification: not by the person who applied it; permitted work is possible again and the denied request stays denied.
        assert tenant_a.post(url + "/verify", step(rel["version"]), role="analyst").status_code == 403
        with tenant_a.conn() as conn:
            with pytest.raises(containment.ContainmentError) as own:
                containment.verify(conn, tenant_a.id, tenant_a.users["analyst"], c["id"], rel["version"])
            assert own.value.code == "own_action"
        with tenant_a.conn() as conn:
            # The table refuses it too, whatever code writes the row: neither the applier as verifier nor the proposer as authorizer.
            for sql in ("UPDATE ai_containments SET verified_by = applied_by WHERE id = CAST(:i AS uuid)",
                        "UPDATE ai_containments SET decided_by = proposed_by WHERE id = CAST(:i AS uuid)"):
                with pytest.raises(IntegrityError), conn.begin_nested():
                    execute(conn, sql, i=c["id"])
        ver = tenant_a.post(url + "/verify", step(rel["version"]), role="auditor").json()
        v = ver["verification"]
        assert ver["status"] == "verified" and v["verdict"] == "verified"
        assert (v["permitted"]["evaluated_now"], v["prohibited"]["evaluated_now"], v["prohibited"]["request_id"]) == ("ALLOW", "DENY", "req-7")
        assert "outside this application" in v["does_not_show"]
    with tenant_a.conn() as conn:
        assert scalar(conn, "SELECT count(*) FROM ai_decisions WHERE request_id LIKE 'req-7%'") == 1       # a probe records no decision
        steps = [r["action"] for r in rows(conn, "SELECT action FROM audit_log WHERE object_type = 'ai_containment' ORDER BY seq")]
        assert steps == ["ai.containment.propose", "ai.containment.authorize", "ai.containment.apply", "ai.containment.release", "ai.containment.verify"]
        assert verify_chain(conn)["ok"] is True
    # Another tenant sees none of it.
    assert tenant_b.get("/ai/containment").json()["items"] == [] and tenant_b.get(f"/ai/containment/{c['id']}").status_code == 404
    assert tenant_b.post(f"/ai/containment/{c['id']}/release", {"expected_version": 1}).status_code == 404
    other_alert, other_sim = _evidence(tenant_b)
    assert tenant_b.post("/ai/containment", _body(alert, other_sim)).status_code == 404                    # another tenant's alert
    assert tenant_b.post("/ai/containment", _body(other_alert, sim)).status_code == 422                    # another tenant's what-if


def test_a_proposal_needs_evidence_that_names_the_agent_and_a_what_if_of_this_pause(tenant_a):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    other = tenant_a.post("/ai/simulations", {"scenario": {"kind": "revoked_delegation", "ref": "grant-01"}}).json()["id"]
    assert tenant_a.post("/ai/containment", _body(alert, other)).json()["error"]["code"] == "simulation_does_not_match"
    assert tenant_a.post("/ai/containment", _body(alert, sim, agent_ref="nobody")).status_code == 404
    with tenant_a.conn() as c:                                                           # an alert that holds no denied request of the agent
        unrelated = scalar(c, """INSERT INTO alerts (tenant_id, rule_id, rule_version, dedup_key, severity, title, window_start, window_end, asset_id)
                                 SELECT :t, 'test-rule', '1', 'k-unrelated', 'low', 'unrelated', now(), now(), asset_id
                                 FROM ai_agents WHERE external_id = :a RETURNING id""", t=tenant_a.id, a=AGENT)
    assert tenant_a.post("/ai/containment", _body(str(unrelated), sim)).json()["error"]["code"] == "evidence_does_not_name_agent"
    for bad in ({"lease_minutes": 241}, {"lease_minutes": 4}, {"action": "shutdown_host"}, {"reason": ""}, {"command": "x"}):
        assert tenant_a.post("/ai/containment", _body(alert, sim, **bad)).status_code == 422, bad
    assert tenant_a.post("/ai/containment", _body(alert, sim), role="viewer").status_code == 403
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_containments") == 0
    cat = tenant_a.get("/ai/containment/actions").json()
    assert [a["id"] for a in cat["actions"] if a["implemented"]] == [
        "pause_agent", "suspend_delegation", "block_agent_tool", "route_to_manual_review"] and cat["can_apply_now"] is False
    assert all("No handler" in a["reason"] or "owner decision" in a["reason"] for a in cat["actions"] if not a["implemented"])


def test_a_lease_ends_by_itself_an_old_authorization_applies_nothing_and_the_budgets_hold(tenant_a, monkeypatch):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    analyst, approver = tenant_a.users["analyst"], tenant_a.users["approver"]
    t0 = datetime.now(UTC)

    def make(key, conn, at):
        c = containment.propose(conn, tenant_a.id, analyst, type("B", (), _body(alert, sim, key=key, lease_minutes=5, incident_id=None, delegation_ref=None, tool_ref=None))())
        return containment.decide(conn, tenant_a.id, approver, str(c["id"]), "approve", None, c["version"], now=at)

    with tenant_a.conn() as conn:
        a = make("k-1", conn, t0)
        with pytest.raises(containment.ContainmentError) as e:                           # not in SHADOW
            containment.apply(conn, tenant_a.id, analyst, str(a["id"]), a["version"], "SHADOW", now=t0)
        assert e.value.code == "not_enforcing"
        with pytest.raises(containment.ContainmentError) as e:                           # an authorization older than an hour
            containment.apply(conn, tenant_a.id, analyst, str(a["id"]), a["version"], "LOCAL_ENFORCE", now=t0 + timedelta(minutes=61))
        assert e.value.code == "authorization_expired"
        assert containment.get(conn, str(a["id"]), now=t0 + timedelta(minutes=61))["state"] == "authorization_expired"
        on = containment.apply(conn, tenant_a.id, analyst, str(a["id"]), a["version"], "LOCAL_ENFORCE", now=t0)
        assert on["expires_at"] == t0 + timedelta(minutes=5)
    with mode(tenant_a, "LOCAL_ENFORCE"), tenant_a.conn() as conn:
        from packages.aigov import service
        from packages.aigov.contracts import ProposalIn
        ask = lambda rid, at: service.evaluate(conn, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(proposal("req-1", request_id=rid)), now=at)  # noqa: E731
        assert ask("lease-1", t0 + timedelta(minutes=4))["reason_codes"] == [containment.PAUSED]
        assert ask("lease-2", t0 + timedelta(minutes=5, seconds=1))["outcome"] == "ALLOW"                 # the lease ended: no job, no release
        late = t0 + timedelta(minutes=6)
        shown = containment.get(conn, str(a["id"]), now=late)
        assert (shown["status"], shown["state"], shown["in_effect"]) == ("applied", "lease_ended", False)
        with pytest.raises(containment.ContainmentError):                                 # still open until a person closes it
            containment.propose(conn, tenant_a.id, analyst, type("B", (), _body(alert, sim, key="k-open", incident_id=None, delegation_ref=None, tool_ref=None))())
        closed = containment.release(conn, tenant_a.id, analyst, str(a["id"]), shown["version"], now=late)
        assert closed["release_kind"] == "lease_ended" and closed["released_at"] == t0 + timedelta(minutes=5)
        # Frequency budget: the fourth pause of one agent in 24 hours is refused.
        for n in (2, 3):
            x = make(f"k-{n}", conn, late)
            x = containment.apply(conn, tenant_a.id, analyst, str(x["id"]), x["version"], "LOCAL_ENFORCE", now=late)
            containment.release(conn, tenant_a.id, analyst, str(x["id"]), x["version"], now=late)
        x = make("k-4", conn, late)
        with pytest.raises(containment.ContainmentError) as e:
            containment.apply(conn, tenant_a.id, analyst, str(x["id"]), x["version"], "LOCAL_ENFORCE", now=late)
        assert e.value.code == "frequency_budget_reached"
        gone = containment.withdraw(conn, tenant_a.id, analyst, str(x["id"]), x["version"])
        assert gone["status"] == "withdrawn"
        # Impact budget: with the limit at zero nothing more can be paused.
        monkeypatch.setattr(containment, "MAX_APPLIED_PER_AGENT_PER_DAY", 99)
        monkeypatch.setattr(containment, "MAX_IN_EFFECT_PER_TENANT", 0)
        y = make("k-5", conn, late)
        with pytest.raises(containment.ContainmentError) as e:
            containment.apply(conn, tenant_a.id, analyst, str(y["id"]), y["version"], "LOCAL_ENFORCE", now=late)
        assert e.value.code == "impact_budget_reached"


def test_verification_without_an_earlier_allowed_request_is_insufficient_and_a_failed_one_says_why(tenant_a):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    analyst, approver = tenant_a.users["analyst"], tenant_a.users["approver"]
    now = datetime.now(UTC)
    with tenant_a.conn() as conn:
        c = containment.propose(conn, tenant_a.id, analyst, type("B", (), _body(alert, sim, incident_id=None, delegation_ref=None, tool_ref=None))())
        c = containment.decide(conn, tenant_a.id, approver, str(c["id"]), "approve", None, c["version"], now=now)
        long_ago = now - timedelta(days=2)                                               # applied before any request of the agent was allowed
        c = containment.apply(conn, tenant_a.id, analyst, str(c["id"]), c["version"], "LOCAL_ENFORCE", now=long_ago + timedelta(days=2))
    admin = tenant_a.admin
    with admin.begin() as o:
        o.exec_driver_sql(f"SELECT set_config('app.tenant_id', '{tenant_a.id}', true)")
        o.exec_driver_sql(f"UPDATE ai_containments SET applied_at = applied_at - interval '2 days', expires_at = expires_at - interval '2 days' WHERE id = '{c['id']}'")
    with tenant_a.conn() as conn:
        shown = containment.get(conn, str(c["id"]))
        r = containment.release(conn, tenant_a.id, analyst, str(c["id"]), shown["version"])
        v = containment.verify(conn, tenant_a.id, approver, str(c["id"]), r["version"])
        assert (v["status"], v["verification"]["verdict"], v["verification"]["permitted"]) == ("released", "insufficient", None)
    with admin.begin() as o:                                                             # back to its real time, then the grant is revoked
        o.exec_driver_sql(f"SELECT set_config('app.tenant_id', '{tenant_a.id}', true)")
        o.exec_driver_sql(f"UPDATE ai_containments SET applied_at = now() WHERE id = '{c['id']}'")
        o.exec_driver_sql("UPDATE ai_delegations SET revoked_at = now() WHERE external_id = 'grant-01'")
    with tenant_a.conn() as conn:
        f = containment.verify(conn, tenant_a.id, approver, str(c["id"]), v["version"])
        assert f["status"] == "verification_failed" and "delegation_revoked" in f["verification"]["why"]
        assert containment.verify(conn, tenant_a.id, approver, str(c["id"]), f["version"])["status"] == "verification_failed"   # can be run again


def test_an_incident_shows_its_response_stage_and_cannot_be_closed_over_an_unfinished_containment(tenant_a, tenant_b):
    seed(tenant_a)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        deny = tenant_a.post("/ai/decisions", proposal("req-7", request_id="st-deny")).json()
        other = tenant_a.post("/ai/decisions", proposal("req-3", request_id="st-other")).json()
        inc = tenant_a.post("/incidents", {"title": "Synthetic: stage walk", "severity": "medium", "alert_ids": [deny["alert_id"]]}).json()
        url = f"/incidents/{inc['id']}"
        stage = lambda: tenant_a.get(url + "/ai-response").json()   # noqa: E731
        first = stage()
        assert (first["stage"], first["has_containment"], first["steps"], first["closing_problems"]) == ("detected", False, [], [])
        assert tenant_a.patch(url, {"status": "investigating"}).status_code == 200 and stage()["stage"] == "investigating"
        assert tenant_a.patch(url, {"status": "investigating", "disposition_code": "duplicate"}).status_code == 422
        sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "paused_agent", "ref": AGENT}}).json()["id"]
        body = {"action": "pause_agent", "agent_ref": AGENT, "alert_id": deny["alert_id"], "simulation_id": sim, "incident_id": inc["id"],
                "reason": "Stage walk.", "lease_minutes": 15, "idempotency_key": "stage-1"}
        # An incident that does not hold the alert, or is closed, cannot be named.
        spare = tenant_a.post("/incidents", {"title": "Synthetic: another incident", "severity": "low",
                                             "alert_ids": [other["alert_id"]] if other.get("alert_id") else []}).json()
        assert tenant_a.post("/ai/containment", {**body, "incident_id": spare["id"], "idempotency_key": "stage-x"}).json()["error"]["code"] == "incident_not_usable"
        c = tenant_a.post("/ai/containment", body).json()
        curl = f"/ai/containment/{c['id']}"
        s = stage()
        assert s["stage"] == "containment_proposed" and [x["step"] for x in s["steps"]] == ["what-if stored", "containment proposed"]
        # Closing is refused at every unfinished point, with the reason.
        refused = tenant_a.patch(url, {"status": "closed", "disposition_code": "confirmed_policy_violation"})
        assert refused.status_code == 409 and refused.json()["error"]["code"] == "response_not_finished" and "undecided" in refused.json()["error"]["message"]
        c = tenant_a.post(curl + "/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
        assert stage()["stage"] == "authorized" and tenant_a.patch(url, {"status": "closed", "disposition_code": "duplicate"}).status_code == 409
        c = tenant_a.post(curl + "/apply", {"expected_version": c["version"]}).json()
        assert stage()["stage"] == "contained" and "in effect" in tenant_a.patch(url, {"status": "closed", "disposition_code": "duplicate"}).json()["error"]["message"]
        # The lease ending moves the stage by itself, but closes nothing.
        with tenant_a.conn() as conn:
            later = datetime.now(UTC) + timedelta(minutes=16)
            assert response.stage(conn, inc["id"], now=later)["stage"] == "recovering"
            assert "lease ended" in [x["step"] for x in response.stage(conn, inc["id"], now=later)["steps"]]
        c = tenant_a.post(curl + "/release", {"expected_version": c["version"]}).json()
        s = stage()
        assert s["stage"] == "verifying" and "not verified" in s["closing_problems"][0]
        assert tenant_a.patch(url, {"status": "closed", "disposition_code": "duplicate"}).status_code == 409
        c = tenant_a.post(curl + "/verify", {"expected_version": c["version"]}, role="auditor").json()
        s = stage()
        assert c["status"] == "verified" and s["stage"] == "recovered" and s["closing_problems"] == [] and s["incident_status"] == "investigating"
        assert [x["step"] for x in s["steps"]] == ["what-if stored", "containment proposed", "containment authorized", "pause applied", "pause released",
                                                   "verification: verified"]
        assert all(x["at"] for x in s["steps"]) and s["steps"][2]["by"] != s["steps"][1]["by"]
        # Verified recovery does not close the incident: a person does, and says why.
        no_code = tenant_a.patch(url, {"status": "closed"})
        assert no_code.status_code == 409 and "disposition code" in no_code.json()["error"]["message"]
        assert tenant_a.patch(url, {"status": "closed", "disposition_code": "not_a_code"}).status_code == 422
        closed = tenant_a.patch(url, {"status": "closed", "disposition_code": "confirmed_policy_violation", "disposition": "Grant narrowed."})
        assert closed.status_code == 200 and closed.json()["disposition_code"] == "confirmed_policy_violation"
        assert stage()["stage"] == "closed"
        assert tenant_a.post("/ai/containment", {**body, "idempotency_key": "stage-2"}).json()["error"]["code"] == "incident_not_usable"
        # An incident no containment names closes as before, without a code.
        assert tenant_a.patch(f"/incidents/{spare['id']}", {"status": "closed"}).status_code == 200
    assert tenant_b.get(url + "/ai-response").status_code == 404
    with tenant_a.conn() as conn:
        # Each status change of the incident is one audit entry; the refused attempts left none.
        assert scalar(conn, "SELECT count(*) FROM audit_log WHERE action = 'incident.status' AND object_id = :i", i=inc["id"]) == 2
        assert verify_chain(conn)["ok"] is True


def test_a_proposal_without_an_incident_is_linked_to_the_one_open_incident_that_holds_its_alert(tenant_a):
    seed(tenant_a)
    alert, sim = _evidence(tenant_a)
    body = {"action": "pause_agent", "agent_ref": AGENT, "alert_id": alert, "simulation_id": sim, "reason": "Link check.", "lease_minutes": 15}
    none = tenant_a.post("/ai/containment", {**body, "idempotency_key": "link-0"}).json()
    assert none["incident_id"] is None                                                     # no incident holds the alert: nothing is invented
    assert tenant_a.post(f"/ai/containment/{none['id']}/withdraw", {"expected_version": none["version"]}).status_code == 200
    inc = tenant_a.post("/incidents", {"title": "Synthetic: link check", "severity": "low", "alert_ids": [alert]}).json()
    linked = tenant_a.post("/ai/containment", {**body, "idempotency_key": "link-1"}).json()
    assert linked["incident_id"] == inc["id"]
    assert tenant_a.get(f"/incidents/{inc['id']}/ai-response").json()["stage"] == "containment_proposed"


def test_suspending_one_delegation_denies_only_requests_under_it_and_is_verified_like_a_pause(tenant_a, tenant_b):
    seed(tenant_a)
    # A second delegation of the same agent, so that "the rest keeps working" can be shown.
    grant = next(d for d in demo.inventory(datetime.now(UTC))["delegations"] if d["external_id"] == "grant-01")
    second = {"data_label": "synthetic", "agents": [], "tools": [], "resources": [], "destinations": [],
              "delegations": [{**grant, "external_id": "grant-02", "task_ref": "second-task"},
                              {**grant, "external_id": "grant-01-child", "parent": "grant-01", "budget_calls": 5}]}
    assert tenant_a.post("/ai/inventory", second, role="tenant_admin").status_code == 201
    with mode(tenant_a, "LOCAL_ENFORCE"):
        under_other = proposal("req-1", request_id="sd-other", delegation_ref="grant-02", task_ref="second-task", run_id="run-sd-2")
        assert tenant_a.post("/ai/decisions", under_other).json()["outcome"] == "ALLOW"
        alert, _ = _evidence(tenant_a)
        sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "revoked_delegation", "ref": "grant-01"}}).json()["id"]
        body = {"action": "suspend_delegation", "agent_ref": AGENT, "delegation_ref": "grant-01", "alert_id": alert, "simulation_id": sim,
                "reason": "Suspend the grant the denied request was made under.", "lease_minutes": 15, "idempotency_key": "sd-1"}
        bad = lambda **over: tenant_a.post("/ai/containment", {**body, "idempotency_key": "sd-bad", **over}).json()["error"]["code"]   # noqa: E731
        assert bad(delegation_ref=None) == "delegation_ref_mismatch" and bad(action="pause_agent") == "delegation_ref_mismatch"
        assert bad(delegation_ref="grant-none") == "delegation_not_found"
        assert bad(delegation_ref="grant-02") == "evidence_does_not_name_agent"            # the alert's denied request was under grant-01
        pause_sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "paused_agent", "ref": AGENT}}).json()["id"]
        assert bad(simulation_id=pause_sim) == "simulation_does_not_match"                 # a what-if of the pause is not one of this suspension
        c = tenant_a.post("/ai/containment", body).json()
        assert (c["action"], c["delegation_ref"], c["action_version"], c["status"]) == ("suspend_delegation", "grant-01", "suspend-delegation-1.0", "proposed")
        url = f"/ai/containment/{c['id']}"
        c = tenant_a.post(url + "/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
        assert tenant_a.post("/ai/decisions", proposal("req-1", request_id="sd-before")).json()["outcome"] == "ALLOW"   # authorized is not applied
        c = tenant_a.post(url + "/apply", {"expected_version": c["version"]}).json()
        chk = c["applied_check"]
        assert chk["effect_confirmed"] is True and chk["permitted"]["reason_now"] == "delegation_suspended_by_containment"
        assert (chk["other_delegation"]["decided_then"], chk["other_delegation"]["evaluated_now"]) == ("ALLOW", "ALLOW")
        # Under the suspended delegation: denied, nothing runs, no budget is used, no alert. Under the other: as before.
        with tenant_a.conn() as conn:
            used = scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'")
            alerts = scalar(conn, "SELECT count(*) FROM alerts")
        d = tenant_a.post("/ai/decisions", proposal("req-1", request_id="sd-during")).json()
        assert (d["outcome"], d["reason_codes"], d["local_effect"], d["alert_id"]) == ("DENY", ["delegation_suspended_by_containment"], None, None)
        assert tenant_a.post("/ai/decisions", {**under_other, "request_id": "sd-other-during"}).json()["outcome"] == "ALLOW"
        # A grant derived from the suspended one carries the suspension: the resolver sets the fact for the whole chain.
        # (This demo grant allows no derived grant, so the decision already denies the request for its chain length.)
        with tenant_a.conn() as conn:
            child = ProposalIn.model_validate(proposal("req-1", request_id="sd-child", delegation_ref="grant-01-child", run_id="run-sd-3"))
            assert service.resolve(conn, tenant_a.id, child, datetime.now(UTC))[0].delegation_suspended is True
            other = ProposalIn.model_validate(under_other)
            assert service.resolve(conn, tenant_a.id, other, datetime.now(UTC))[0].delegation_suspended is False
        assert tenant_a.post("/ai/decisions", child.model_dump(mode="json")).json()["outcome"] == "DENY"
        with tenant_a.conn() as conn:
            assert scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == used
            assert scalar(conn, "SELECT count(*) FROM alerts") == alerts
            row = rows(conn, "SELECT revoked_at, expires_at FROM ai_delegations WHERE external_id = 'grant-01'")[0]
            assert row["revoked_at"] is None                                               # the delegation's own record is untouched
            # The lease ends by itself, judged at the decision.
            facts, _ = service.resolve(conn, tenant_a.id, ProposalIn.model_validate(proposal("req-1")), datetime.now(UTC) + timedelta(minutes=16))
            assert facts.delegation_suspended is False and facts.agent_paused is False
        assert tenant_a.get("/ai/containment").json()["in_effect"] == 1
        c = tenant_a.post(url + "/release", {"expected_version": c["version"]}).json()
        c = tenant_a.post(url + "/verify", {"expected_version": c["version"]}, role="auditor").json()
        v = c["verification"]
        assert c["status"] == "verified" and "before the suspension" in v["why"]
        assert (v["permitted"]["evaluated_now"], v["prohibited"]["evaluated_now"], v["other_delegation"]["evaluated_now"]) == ("ALLOW", "DENY", "ALLOW")
        assert tenant_a.post("/ai/decisions", proposal("req-1", request_id="sd-after")).json()["outcome"] == "ALLOW"
    cat = {a["id"]: a for a in tenant_a.get("/ai/containment/actions").json()["actions"]}
    assert cat["suspend_delegation"]["implemented"] is True and cat["quarantine_document"]["implemented"] is False
    assert tenant_b.get(url).status_code == 404
    with tenant_a.conn() as conn:
        assert verify_chain(conn)["ok"] is True


def test_blocking_one_tool_for_one_agent_denies_only_its_requests_with_that_tool(tenant_a, tenant_b):
    seed(tenant_a)
    TOOL = "broker-message"
    with mode(tenant_a, "LOCAL_ENFORCE"):
        with_tool = proposal("req-3", request_id="bt-with", destination_ref="broker-known", run_id="run-bt")
        other_tool = proposal("req-1", request_id="bt-other", run_id="run-bt")
        assert tenant_a.post("/ai/decisions", with_tool).json()["outcome"] == "ALLOW"          # the agent was allowed this tool before
        assert tenant_a.post("/ai/decisions", other_tool).json()["outcome"] == "ALLOW"
        alert, pause_sim = _evidence(tenant_a)                                               # req-7: denied, and it named broker-message
        sim = tenant_a.post("/ai/simulations", {"scenario": {"kind": "agent_tool_unavailable", "ref": TOOL, "agent_ref": AGENT}}).json()["id"]
        body = {"action": "block_agent_tool", "agent_ref": AGENT, "tool_ref": TOOL, "alert_id": alert, "simulation_id": sim,
                "reason": "Block the tool the denied request named, for this agent only.", "lease_minutes": 15, "idempotency_key": "bt-1"}
        bad = lambda **over: tenant_a.post("/ai/containment", {**body, "idempotency_key": "bt-bad", **over}).json()["error"]["code"]   # noqa: E731
        assert bad(tool_ref=None) == "tool_ref_mismatch" and bad(action="pause_agent") == "tool_ref_mismatch"
        assert bad(tool_ref="tool-none") == "tool_not_found"
        assert bad(tool_ref="load-board") == "evidence_does_not_name_agent"                  # the alert's denied request named another tool
        assert bad(simulation_id=pause_sim) == "simulation_does_not_match"                    # a what-if of the pause is not one of this tool
        other = lambda **sc: tenant_a.post("/ai/simulations", {"scenario": sc}).json()["id"]    # noqa: E731
        # Nor is a what-if of another tool, of this tool for every agent, or of this tool for another agent.
        assert bad(simulation_id=other(kind="agent_tool_unavailable", ref="load-board", agent_ref=AGENT)) == "simulation_does_not_match"
        assert bad(simulation_id=other(kind="tool_unavailable", ref=TOOL)) == "simulation_does_not_match"
        second = {"data_label": "synthetic", "tools": [], "resources": [], "destinations": [], "delegations": [],
                  "agents": [{**next(a for a in demo.inventory(datetime.now(UTC))["agents"] if a["external_id"] == AGENT),
                              "external_id": "second-agent", "identity_external_id": None}]}
        assert tenant_a.post("/ai/inventory", second, role="tenant_admin").status_code == 201
        assert bad(simulation_id=other(kind="agent_tool_unavailable", ref=TOOL, agent_ref="second-agent")) == "simulation_does_not_match"
        c = tenant_a.post("/ai/containment", body).json()
        assert (c["action"], c["tool_ref"], c["delegation_ref"], c["action_version"], c["status"]) == \
            ("block_agent_tool", TOOL, None, "block-agent-tool-1.0", "proposed")
        url = f"/ai/containment/{c['id']}"
        assert tenant_a.post(url + "/decision", {"decision": "approve", "expected_version": c["version"]}).status_code == 403   # the proposer
        c = tenant_a.post(url + "/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
        assert tenant_a.post("/ai/decisions", {**with_tool, "request_id": "bt-before"}).json()["outcome"] == "ALLOW"            # authorized is not applied
        c = tenant_a.post(url + "/apply", {"expected_version": c["version"]}).json()
        chk = c["applied_check"]
        assert chk["effect_confirmed"] is True and chk["permitted"]["reason_now"] == containment.BLOCKED
        assert (chk["other_tool"]["tool_ref"], chk["other_tool"]["decided_then"], chk["other_tool"]["evaluated_now"]) == ("load-board", "ALLOW", "ALLOW")
        with tenant_a.conn() as conn:
            used = scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'")
            alerts = scalar(conn, "SELECT count(*) FROM alerts")
            tools = rows(conn, "SELECT external_id, tool_version, status, updated_at FROM ai_tools ORDER BY 1, 2")
            agent = rows(conn, "SELECT status, approval_state, updated_at FROM ai_agents WHERE external_id = :a", a=AGENT)
        # With the tool: denied, nothing runs, no budget, no alert, whatever the version named. With another tool: as before.
        for i, version in enumerate(("1.0", "1.1", "9.9")):
            got = tenant_a.post("/ai/decisions", {**with_tool, "request_id": f"bt-during-{i}", "tool_version": version}).json()
            assert (got["outcome"], got["reason_codes"], got["local_effect"], got["alert_id"]) == ("DENY", [containment.BLOCKED], None, None), got
        assert tenant_a.post("/ai/decisions", {**other_tool, "request_id": "bt-other-during"}).json()["outcome"] == "ALLOW"
        with tenant_a.conn() as conn:
            assert scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == used + 1   # only the other tool's call
            assert scalar(conn, "SELECT count(*) FROM alerts") == alerts
            # Neither the tool's nor the agent's record was written: the block is a fact the decision reads.
            assert rows(conn, "SELECT external_id, tool_version, status, updated_at FROM ai_tools ORDER BY 1, 2") == tools
            assert rows(conn, "SELECT status, approval_state, updated_at FROM ai_agents WHERE external_id = :a", a=AGENT) == agent
        # Another tenant with the same names is not touched (the gateway mode of this block holds for the whole application).
        seed(tenant_b)
        assert tenant_b.post("/ai/decisions", {**with_tool, "request_id": "bt-b"}).json()["outcome"] == "ALLOW"
        # The list names the tool; release and verification work as for a pause.
        listed = next(x for x in tenant_a.get("/ai/containment").json()["items"] if x["id"] == c["id"])
        assert listed["in_effect"] is True and listed["tool_ref"] == TOOL
        rel = tenant_a.post(url + "/release", {"expected_version": c["version"]}).json()
        assert tenant_a.post("/ai/decisions", {**with_tool, "request_id": "bt-after"}).json()["outcome"] == "ALLOW"
        assert tenant_a.post(url + "/verify", {"expected_version": rel["version"]}, role="analyst").status_code == 403      # the person who applied it
        ver = tenant_a.post(url + "/verify", {"expected_version": rel["version"]}, role="auditor").json()
        v = ver["verification"]
        assert ver["status"] == "verified" and "tool block" in v["why"]
        assert (v["permitted"]["tool_ref"], v["permitted"]["evaluated_now"], v["prohibited"]["evaluated_now"]) == (TOOL, "ALLOW", "DENY")
    with tenant_a.conn() as conn:
        assert scalar(conn, "SELECT count(*) FROM ai_decisions WHERE request_id LIKE 'bt-with%' OR request_id LIKE 'req-7%'") == 2   # probes record nothing
        said = rows(conn, "SELECT reason FROM audit_log WHERE object_type = 'ai_containment' AND action = 'ai.containment.apply'")
        assert said[-1]["reason"].startswith(f"blocked tool {TOOL} for {AGENT} until ")
        assert verify_chain(conn)["ok"] is True
    # The catalog and the autonomy table name it; the tenant-wide form stays unbuilt, with the reason.
    actions = {a["id"]: a for a in tenant_a.get("/ai/containment/actions").json()["actions"]}
    assert actions["block_agent_tool"]["implemented"] is True and actions["disable_demo_tool"]["implemented"] is False
    assert "owner decision" in actions["disable_demo_tool"]["reason"]


def test_routing_an_agent_to_manual_review_holds_what_would_be_allowed_and_never_changes_a_denial(tenant_a, tenant_b):
    seed(tenant_a)
    HELD = [containment.HELD]
    with mode(tenant_a, "LOCAL_ENFORCE"):
        ok_req = proposal("req-1", request_id="rv-ok", run_id="run-rv")
        assert tenant_a.post("/ai/decisions", ok_req).json()["outcome"] == "ALLOW"
        alert, sim = _evidence(tenant_a)
        body = {**_body(alert, sim, key="rv-1"), "action": "route_to_manual_review"}
        bad = lambda **over: tenant_a.post("/ai/containment", {**body, "idempotency_key": "rv-bad", **over}).json()["error"]["code"]   # noqa: E731
        assert bad(tool_ref="broker-message") == "tool_ref_mismatch" and bad(delegation_ref="grant-01") == "delegation_ref_mismatch"
        c = tenant_a.post("/ai/containment", body).json()
        assert (c["action"], c["action_version"], c["tool_ref"], c["delegation_ref"]) == ("route_to_manual_review", "route-to-manual-review-1.0", None, None)
        url = f"/ai/containment/{c['id']}"
        c = tenant_a.post(url + "/decision", {"decision": "approve", "expected_version": c["version"]}, role="approver").json()
        assert tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-before"}).json()["outcome"] == "ALLOW"       # authorized is not applied
        c = tenant_a.post(url + "/apply", {"expected_version": c["version"]}).json()
        chk = c["applied_check"]
        assert chk["effect_confirmed"] is True and (chk["permitted"]["evaluated_now"], chk["permitted"]["reason_now"]) == ("REQUIRE_REVIEW", containment.HELD)
        with tenant_a.conn() as conn:
            used = scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'")
            alerts = scalar(conn, "SELECT count(*) FROM alerts")
            agent = rows(conn, "SELECT status, approval_state, updated_at FROM ai_agents WHERE external_id = :a", a=AGENT)
        # What would be allowed waits for a second person: nothing runs, nothing is charged, no alert.
        held = tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-held"}).json()
        assert (held["outcome"], held["reason_codes"], held["local_effect"], held["alert_id"]) == ("REQUIRE_REVIEW", HELD, None, None)
        assert held["review"]["status"] == "pending" and "second_person_review" in held["obligations"]
        again = tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-held"}).json()            # a retry waits on the same review
        assert again["review"]["id"] == held["review"]["id"]
        # The reviewer's list says why it waits.
        listed = next(r for r in tenant_a.get("/ai/reviews", role="approver").json()["items"] if r["id"] == held["review"]["id"])
        assert listed["held_because"] == containment.HELD
        # A repeat of a request that ran before the hold is held as well, as a pause would deny it: its earlier effect is not shown.
        repeat = tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-before"}).json()
        assert (repeat["outcome"], repeat["reason_codes"], repeat["local_effect"]) == ("REQUIRE_REVIEW", HELD, None)
        # What would be denied stays denied, with its own reason and its alert: the hold never softens a denial.
        deny = tenant_a.post("/ai/decisions", proposal("req-7", request_id="rv-deny")).json()
        assert deny["outcome"] == "DENY" and deny["reason_codes"] != HELD and deny["alert_id"]
        with tenant_a.conn() as conn:
            assert scalar(conn, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == used
            assert scalar(conn, "SELECT count(*) FROM alerts WHERE id <> CAST(:d AS uuid)", d=deny["alert_id"]) in (alerts, alerts - 1)
            assert rows(conn, "SELECT status, approval_state, updated_at FROM ai_agents WHERE external_id = :a", a=AGENT) == agent
        # The requester cannot release their own request; another person's approval releases that one request, once.
        rid = held["review"]["id"]
        ok = {"decision": "approve", "expected_version": held["review"]["version"]}
        assert tenant_a.post(f"/ai/reviews/{rid}/decision", ok, role="analyst").status_code == 403
        assert tenant_a.post(f"/ai/reviews/{rid}/decision", ok, role="approver").status_code == 200
        ran = tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-held"}).json()
        assert (ran["outcome"], ran["reason_codes"]) == ("ALLOW", ["approved_after_review"]) and ran["local_effect"]
        assert tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-next"}).json()["reason_codes"] == HELD      # the next one is held again
        # Another tenant with the same names is not held.
        seed(tenant_b)
        assert tenant_b.post("/ai/decisions", {**ok_req, "request_id": "rv-b"}).json()["outcome"] == "ALLOW"
        listed = next(x for x in tenant_a.get("/ai/containment").json()["items"] if x["id"] == c["id"])
        assert listed["in_effect"] is True and listed["action"] == "route_to_manual_review"
        rel = tenant_a.post(url + "/release", {"expected_version": c["version"]}).json()
        free = tenant_a.post("/ai/decisions", {**ok_req, "request_id": "rv-after"}).json()
        assert (free["outcome"], free["reason_codes"]) == ("ALLOW", ["within_delegation"])
        ver = tenant_a.post(url + "/verify", {"expected_version": rel["version"]}, role="auditor").json()
        assert ver["status"] == "verified" and "routing to review" in ver["verification"]["why"]
    with tenant_a.conn() as conn:
        said = rows(conn, "SELECT reason FROM audit_log WHERE object_type = 'ai_containment' AND action = 'ai.containment.apply'")
        assert said[-1]["reason"].startswith(f"routed requests of {AGENT} to manual review until ")
        assert verify_chain(conn)["ok"] is True
    actions = {a["id"]: a for a in tenant_a.get("/ai/containment/actions").json()["actions"]}
    assert actions["route_to_manual_review"]["implemented"] is True and "stays denied" in actions["route_to_manual_review"]["effect"]
