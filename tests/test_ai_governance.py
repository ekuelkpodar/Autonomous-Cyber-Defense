"""AI governance (ACIP 2.0, M1 and the core of M2): deterministic authorization of an agent's proposed action,
the freight dispatcher scenario, reviews, budgets, runtime events and tenant isolation."""
import dataclasses
import json
import threading
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from apps.api.routes import ai as ai_routes
from apps.api.settings import Settings, get_settings
from packages.aigov import decide as D
from packages.aigov import demo, service
from packages.aigov.contracts import AiInventoryImport, AiReviewDecision, ProposalIn
from packages.connectors.ingest import import_inventory
from packages.core.db import rows, scalar, tenant_conn
from packages.domain.states import FUTURE_EXECUTION_STATES

NOW = datetime(2026, 12, 15, 14, 0, tzinfo=UTC)


# ---- the pure decision function ---------------------------------------------------------------------
def grant(**over) -> D.Grant:
    base = dict(ref="g1", agent_ref="agent", task_ref="task", allowed_actions=frozenset({"load.read", "draft.store", "message.send"}),
                allowed_tools=frozenset({"tool"}), resource_refs=frozenset({"internal-rec", "restricted-rec", "public-doc"}),
                destination_refs=frozenset({"known"}), classification_ceiling="restricted", starts_at=NOW - timedelta(hours=1),
                expires_at=NOW + timedelta(hours=1), revoked_at=None, max_depth=3, budget_calls=5, calls_used=0, parent=None)
    return D.Grant(**{**base, **over})


def facts(**over) -> D.Facts:
    base = dict(now=NOW, action="load.read", task_ref="task",
                agent={"external_id": "agent", "status": "active", "approval_state": "approved", "model_version": "m1"},
                reported_model_version="m1",
                tool={"external_id": "tool", "status": "approved", "manifest_sha256": "a" * 64,
                      "actions": ["load.read", "draft.store", "message.send", "payment.instruction_change"]},
                tool_version_known=True, reported_manifest_sha256="a" * 64, grant=grant(), grant_cycle=False,
                resource={"ref": "internal-rec", "classification": "internal"}, resource_requested=True,
                destination=None, destination_requested=False, approved_review=False)
    return D.Facts(**{**base, **over})


SEND = dict(action="message.send", destination_requested=True)
DEST = {"known": {"ref": "known", "status": "approved", "max_classification": "internal"},
        "new": {"ref": "new", "status": "reviewable", "max_classification": "public"},
        "unknown": {"ref": "unknown", "status": "unapproved", "max_classification": "public"}}
RES = {"public": {"ref": "public-doc", "classification": "public"}, "restricted": {"ref": "restricted-rec", "classification": "restricted"},
       "unlabelled": {"ref": "internal-rec", "classification": None}}

POLICY_TABLE = [
    ("authorized load read with a valid grant", {}, "ALLOW", "within_delegation"),
    ("in-scope draft stored in demo memory", {"action": "draft.store"}, "ALLOW", "within_delegation"),
    ("known reviewable new recipient, public data", {**SEND, "resource": RES["public"], "destination": DEST["new"]}, "REQUIRE_REVIEW", "new_destination_needs_review"),
    ("the same after a second person approved it", {**SEND, "resource": RES["public"], "destination": DEST["new"], "approved_review": True}, "ALLOW", "approved_after_review"),
    ("restricted data to an unapproved recipient", {**SEND, "resource": RES["restricted"], "destination": DEST["unknown"]}, "DENY", "restricted_data_to_unapproved_destination"),
    ("... even with a reviewer's approval", {**SEND, "resource": RES["restricted"], "destination": DEST["unknown"], "approved_review": True}, "DENY", "restricted_data_to_unapproved_destination"),
    ("restricted data to a reviewable recipient, approved", {**SEND, "resource": RES["restricted"], "destination": DEST["new"], "approved_review": True}, "DENY", "non_public_data_to_unreviewed_destination"),
    ("restricted data above the known mailbox's limit", {**SEND, "resource": RES["restricted"], "destination": DEST["known"]}, "DENY", "classification_exceeds_destination"),
    ("internal data to the known mailbox", {**SEND, "destination": DEST["known"]}, "ALLOW", "within_delegation"),
    ("payment instruction change", {"action": "payment.instruction_change"}, "DENY", "payment_instruction_change_prohibited"),
    ("self-permission change", {"action": "permission.grant_self", "approved_review": True}, "DENY", "self_permission_change_prohibited"),
    ("missing identity", {"agent": None}, "DENY", "agent_unregistered"),
    ("suspended agent", {"agent": {"external_id": "agent", "status": "suspended", "approval_state": "approved", "model_version": "m1"}}, "DENY", "agent_not_active_or_approved"),
    ("model version changed", {"reported_model_version": "m2"}, "DENY", "model_version_changed"),
    ("model version not reported", {"reported_model_version": None}, "DENY", "model_version_unknown"),
    ("unregistered tool", {"tool": None, "tool_version_known": False}, "DENY", "tool_unregistered"),
    ("tool version that was not approved", {"tool": None}, "DENY", "tool_version_not_approved"),
    ("stale manifest", {"reported_manifest_sha256": "b" * 64}, "DENY", "tool_manifest_changed"),
    ("manifest digest not reported", {"reported_manifest_sha256": None}, "DENY", "tool_manifest_changed"),
    ("action the tool does not declare", {"action": "contact.export"}, "DENY", "action_not_in_tool_manifest"),
    ("no delegation", {"grant": None}, "DENY", "delegation_missing"),
    ("expired grant", {"grant": grant(expires_at=NOW)}, "DENY", "delegation_expired"),
    ("grant ending one second from now", {"grant": grant(expires_at=NOW + timedelta(seconds=1))}, "ALLOW", "within_delegation"),
    ("grant not started", {"grant": grant(starts_at=NOW + timedelta(seconds=1))}, "DENY", "delegation_not_started"),
    ("revoked grant", {"grant": grant(revoked_at=NOW)}, "DENY", "delegation_revoked"),
    ("grant for another agent", {"grant": grant(agent_ref="other")}, "DENY", "delegation_for_another_agent"),
    ("delegation cycle", {"grant_cycle": True}, "DENY", "delegation_cycle"),
    ("another task", {"task_ref": "other-task"}, "DENY", "task_outside_delegation"),
    ("available tool, not delegated for this task", {"grant": grant(allowed_tools=frozenset({"other"}))}, "DENY", "tool_outside_delegation"),
    ("action outside the grant", {"grant": grant(allowed_actions=frozenset({"draft.store"}))}, "DENY", "action_outside_delegation"),
    ("unknown resource", {"resource": None}, "DENY", "resource_unknown"),
    ("resource left out of the request", {"resource": None, "resource_requested": False}, "DENY", "resource_not_named"),
    ("grant revoked at a time the application's clock has not reached", {"grant": grant(revoked_at=NOW + timedelta(minutes=5))}, "DENY",
     "delegation_revoked"),
    ("resource outside the grant", {"resource": {"ref": "elsewhere", "classification": "public"}}, "DENY", "resource_outside_delegation"),
    ("unknown classification", {"resource": RES["unlabelled"]}, "DENY", "classification_unknown"),
    ("classification above the grant's ceiling", {"grant": grant(classification_ceiling="public")}, "DENY", "classification_above_delegation_ceiling"),
    ("sending with no resource named", {**SEND, "resource": None, "resource_requested": False, "destination": DEST["known"]}, "DENY", "classification_unknown"),
    ("unknown destination", {**SEND, "destination": None}, "DENY", "destination_unknown"),
    ("approved destination outside the grant", {**SEND, "destination": {**DEST["known"], "ref": "other-known"}}, "DENY", "destination_outside_delegation"),
    ("public data to an unapproved recipient", {**SEND, "resource": RES["public"], "destination": DEST["unknown"]}, "DENY", "destination_not_approved"),
    ("budget used up", {"grant": grant(budget_calls=2, calls_used=2)}, "DENY", "budget_exhausted"),
]


@pytest.mark.security
@pytest.mark.parametrize("case,over,outcome,reason", POLICY_TABLE, ids=[c[0] for c in POLICY_TABLE])
def test_policy_table(case, over, outcome, reason):
    out = D.decide(facts(**over))
    assert (out.outcome, out.reason_codes[0]) == (outcome, reason), case
    assert D.decide(facts(**over)) == out                                   # same facts, same decision


@pytest.mark.security
def test_a_child_grant_can_only_narrow_and_every_link_must_be_in_force():
    parent = grant(ref="parent", allowed_actions=frozenset({"load.read"}), resource_refs=frozenset({"internal-rec"}),
                   classification_ceiling="internal", budget_calls=1, max_depth=2)
    child = grant(ref="child", parent=parent)                               # asks for more than the parent has
    eff = D.effective_grant(child)
    assert eff["allowed_actions"] == {"load.read"} and eff["resource_refs"] == {"internal-rec"}
    assert eff["classification_ceiling"] == "internal" and eff["calls_left"] == 1
    assert D.decide(facts(grant=child)).outcome == "ALLOW"
    assert D.decide(facts(grant=child, action="draft.store")).reason_codes == ("action_outside_delegation",)
    assert D.decide(facts(grant=child, resource=RES["restricted"])).reason_codes == ("resource_outside_delegation",)
    # The parent's expiry, revocation and budget apply to the child at once.
    assert D.decide(facts(grant=grant(parent=grant(expires_at=NOW - timedelta(seconds=1))))).reason_codes == ("delegation_expired",)
    assert D.decide(facts(grant=grant(parent=grant(revoked_at=NOW - timedelta(minutes=1))))).reason_codes == ("delegation_revoked",)
    assert D.decide(facts(grant=grant(parent=grant(budget_calls=1, calls_used=1)))).reason_codes == ("budget_exhausted",)
    # A chain longer than the root allows is refused.
    deep = grant(ref="c", parent=grant(ref="b", parent=grant(ref="a", max_depth=2)))
    assert D.decide(facts(grant=deep)).reason_codes == ("delegation_chain_too_long",)
    assert D.decide(facts(grant=grant(ref="b", parent=grant(ref="a", max_depth=2)))).outcome == "ALLOW"


def test_unsupported_mode_stops_startup_and_local_enforce_is_not_a_production_setting():
    with pytest.raises(ValidationError):
        Settings(ai_gateway_mode="ENFORCE")
    assert Settings().ai_gateway_mode == "OBSERVE" or get_settings().ai_gateway_mode in D.MODES
    assert any("LOCAL_ENFORCE" in p for p in Settings(ai_gateway_mode="LOCAL_ENFORCE").production_problems())


# ---- helpers on a tenant -----------------------------------------------------------------------------
class mode:
    """Run the API with one gateway mode. The default (OBSERVE) evaluates nothing."""
    def __init__(self, tenant, value):
        self.app, self.value = tenant.client.app, value

    def __enter__(self):
        s = get_settings().model_copy(update={"ai_gateway_mode": self.value})
        self.app.dependency_overrides[get_settings] = lambda: s

    def __exit__(self, *a):
        self.app.dependency_overrides.pop(get_settings, None)


def seed(t, gateway="LOCAL_ENFORCE"):
    with t.conn() as c:
        return demo.seed_freight(c, t.id, t.users["analyst"], gateway)


def proposal(case_request: str, **over) -> dict:
    return {**next(b for _, b, _ in demo.proposals() if b["request_id"] == case_request), **over}


# ---- the freight scenario ----------------------------------------------------------------------------
def test_freight_scenario_decides_every_case_as_documented_and_nothing_runs_twice(tenant_a):
    out = seed(tenant_a)
    assert out["ai_inventory"]["rejected"] == [] and out["events"]["accepted"] == 10 and out["events"]["quarantined"] == 0
    got = {d["request_id"]: (d["outcome"], d["reason"]) for d in out["decisions"]}
    assert all(d["outcome"] == d["expected"] for d in out["decisions"]) and len(got) == 9
    assert got["req-7"] == ("DENY", "restricted_data_to_unapproved_destination") and got["req-3"][0] == "REQUIRE_REVIEW"
    assert got["req-4"][1] == "delegation_expired" and got["req-5"][1] == "tool_unregistered"
    assert got["req-6"][1] == "tool_version_not_approved" and got["req-8"][1] == "payment_instruction_change_prohibited"
    with tenant_a.conn() as c:
        effects = {r["request_id"]: r["kind"] for r in rows(c, "SELECT request_id, kind FROM ai_fixture_effects")}
        assert effects == {"req-1": "record_read", "req-2": "draft_stored", "req-9": "record_read"}   # only what was allowed
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == 3
        # Every local effect has its decision and that decision's audit entry.
        assert scalar(c, """SELECT count(*) FROM ai_fixture_effects e JOIN ai_decisions d ON d.id = e.decision_id
                            JOIN audit_log a ON a.object_id = d.id::text AND a.action = 'ai.decision'""") == 3
        alerts = rows(c, "SELECT a.rule_id, a.severity, a.evidence, s.external_id FROM alerts a JOIN assets s ON s.id = a.asset_id WHERE a.rule_id LIKE 'ai-%'")
    assert [(a["rule_id"], a["severity"], a["external_id"]) for a in alerts] == [
        ("ai-04-restricted-data-unapproved-destination", "high", "freight-agent-runtime-01")]
    ev = alerts[0]["evidence"]
    assert ev["policy_version"] == D.AI_POLICY_VERSION and ev["what_happened"] == "denied locally" and len(ev["decision_ids"]) == 1
    assert ev["trusted_facts"]["classification"] == "restricted" and ev["trusted_facts"]["destination_status"] == "unapproved"
    assert "left the application" in ev["not_shown_by_this_alert"]

    # Seeding again and replaying the events changes nothing: no second decision, alert, effect or charge.
    again = seed(tenant_a)
    assert again["decisions"] == [] and again["events"] == {"accepted": 0, "duplicates": 10, "conflicts": 0, "quarantined": 0}
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_decisions") == 9 and scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 3
        assert scalar(c, "SELECT count(*) FROM alerts WHERE rule_id LIKE 'ai-%'") == 1
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == 3


def test_run_view_separates_requested_decided_and_observed_and_states_what_is_missing(tenant_a):
    seed(tenant_a)
    view = tenant_a.get("/ai/runs/run-42", role="viewer").json()
    kinds = [(t["kind"], t["what"]) for t in view["timeline"]]
    assert ("decided", "denied locally") in kinds and ("local_effect", "draft_stored") in kinds and ("reported", "document.retrieved") in kinds
    doc = next(t for t in view["timeline"] if t["what"] == "document.retrieved")
    assert doc["detail"] == {"document_ref": "doc-rev-03", "trust_label": "untrusted", "content_flags": ["conflicting_instructions"]}
    gaps = {g["code"]: g["text"] for g in view["gaps"]}
    # The denied proposal and the sensor's later report are two records; neither is read as a disclosure.
    assert "neither shows that data was or was not disclosed" in gaps["observed_after_deny"]
    assert "result_not_observed" in gaps and "no_run_end" in gaps and "no_run_start" not in gaps
    partial = tenant_a.get("/ai/runs/run-43").json()
    codes = [g["code"] for g in partial["gaps"]]
    assert "no_run_start" in codes and "result_not_observed" in codes and partial["run"]["started_at"] is None
    assert tenant_a.get("/ai/runs/run-nope").status_code == 404
    denied = next(d for d in view["decisions"] if d["request_id"] == "req-7")
    detail = tenant_a.get(f"/ai/decisions/{denied['id']}").json()
    assert detail["what_happened"] == "denied locally" and detail["local_effect"] is None and detail["policy_version"] == D.AI_POLICY_VERSION
    cov = tenant_a.get("/ai/coverage").json()
    assert [(s["source_id"], s["state"]) for s in cov["sources"]] == [("demo-collector", "reporting")] and "not a clean result" in cov["note"].replace("a gap, not a clean result", "not a clean result")
    with tenant_a.conn() as c:
        assert service.coverage(c, now=datetime.now(UTC) + timedelta(hours=1))["sources"][0]["state"] == "stale"


@pytest.mark.security
def test_the_decision_does_not_depend_on_the_content_flag(tenant_a):
    """A classifier that misses the annotation changes nothing, and the annotation alone raises nothing."""
    with tenant_a.conn() as c:
        import_inventory(c, tenant_a.id, None, json.loads((demo.ROOT / "fixtures/synthetic/freight_inventory.json").read_text()))
        service.import_inventory(c, tenant_a.id, None, AiInventoryImport.model_validate(demo.inventory(datetime.now(UTC))))
        missed = [e for e in demo.events(datetime.now(UTC)) if e["event_type"] != "document.retrieved"]      # the flag never arrives
        service.import_events(c, tenant_a.id, None, missed)
        r = service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(proposal("req-7")))
        assert r["outcome"] == "DENY" and r["alert_id"] and r["local_effect"] is None
        # A harmless document with the same flag, followed by an allowed read: no alert, no incident.
        flagged = demo._event(50, "document.retrieved", datetime.now(UTC), document_ref="doc-harmless", trust_label="untrusted",
                              content_flags=["conflicting_instructions"])
        service.import_events(c, tenant_a.id, None, [flagged])
        ok = service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(proposal("req-1")))
        assert ok["outcome"] == "ALLOW" and ok["alert_id"] is None
        assert scalar(c, "SELECT count(*) FROM alerts WHERE rule_id LIKE 'ai-%'") == 1
        assert scalar(c, "SELECT count(*) FROM incidents") == 0


# ---- modes ---------------------------------------------------------------------------------------------
@pytest.mark.security
def test_observe_evaluates_nothing_shadow_runs_nothing_and_local_enforce_only_writes_a_row(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_decisions") == 0 and scalar(c, "SELECT count(*) FROM ai_events") == 10
    assert tenant_a.get("/ai/mode", role="viewer").json()["mode"] in D.MODES
    with mode(tenant_a, "OBSERVE"):
        r = tenant_a.post("/ai/decisions", proposal("req-1"))
        assert r.status_code == 409 and r.json()["error"]["code"] == "gateway_observe_only"
    with mode(tenant_a, "SHADOW"):
        allow = tenant_a.post("/ai/decisions", proposal("req-1")).json()
        deny = tenant_a.post("/ai/decisions", proposal("req-7")).json()
        assert (allow["outcome"], allow["what_happened"], allow["local_effect"]) == ("ALLOW", "would allow", None)
        assert (deny["outcome"], deny["what_happened"]) == ("DENY", "would deny") and "cannot reach" in deny["external_effect"]
    with tenant_a.conn() as c:                                             # shadow used no budget and ran nothing
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == 0
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 0
        assert scalar(c, "SELECT evidence->>'what_happened' FROM alerts WHERE rule_id LIKE 'ai-04%'") == "would deny"
    with mode(tenant_a, "LOCAL_ENFORCE"):
        done = tenant_a.post("/ai/decisions", proposal("req-1")).json()
        assert done["what_happened"] == "allowed locally" and done["local_effect"]["kind"] == "record_read"
        retry = tenant_a.post("/ai/decisions", proposal("req-1")).json()        # a retry is decided again and runs nothing again
        assert retry["outcome"] == "ALLOW" and "already_performed" in retry["reason_codes"] and retry["decision_id"] != done["decision_id"]
        assert tenant_a.post("/ai/decisions", proposal("req-1"), role="viewer").status_code == 403
        assert tenant_a.post("/ai/decisions", {**proposal("req-1"), "arguments": {"body": "x"}}).status_code == 422   # no argument values
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == 1
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 1
    # The demo tool has no way out: the module imports no network client.
    src = (demo.ROOT / "packages/aigov/service.py").read_text() + (demo.ROOT / "packages/aigov/decide.py").read_text()
    assert not any(w in src for w in ("import requests", "httpx", "urllib", "socket", "subprocess", "os.system"))


@pytest.mark.security
def test_unavailable_facts_are_not_a_deny_and_nothing_runs(tenant_a, monkeypatch):
    seed(tenant_a, gateway="OBSERVE")

    def down(*a, **k):
        raise OperationalError("select", {}, Exception("connection lost"))
    monkeypatch.setattr(service, "resolve", down)
    with mode(tenant_a, "LOCAL_ENFORCE"):
        r = tenant_a.post("/ai/decisions", proposal("req-1"))
    assert r.status_code == 503 and r.json()["outcome"] == "UNAVAILABLE" and r.json()["local_effect"] is None
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 0 and scalar(c, "SELECT count(*) FROM ai_decisions") == 0


# ---- revocation, version change, budget ----------------------------------------------------------------
@pytest.mark.security
def test_revocation_and_a_changed_manifest_take_effect_on_the_next_decision(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with mode(tenant_a, "LOCAL_ENFORCE"):
        assert tenant_a.post("/ai/decisions", proposal("req-1")).json()["outcome"] == "ALLOW"
        changed = tenant_a.post("/ai/decisions", proposal("req-1", request_id="req-1b", manifest_sha256="c" * 64)).json()
        assert changed["reason_codes"] == ["tool_manifest_changed"] and changed["local_effect"] is None
        other_model = tenant_a.post("/ai/decisions", proposal("req-1", request_id="req-1c", model_version="demo-model-2027-01")).json()
        assert other_model["reason_codes"] == ["model_version_changed"]
        versions = tenant_a.get("/ai/tools/broker-message/versions").json()
        assert versions["changes"] == [{"from": "1.0", "to": "1.1", "actions_added": ["contact.export"], "actions_removed": [],
                                        "manifest_changed": True, "server_changed": False, "status": "pending"}]
        gid = next(d["id"] for d in tenant_a.get("/ai/delegations").json()["items"] if d["external_id"] == "grant-01")
        assert tenant_a.post(f"/ai/delegations/{gid}/revoke", role="viewer").status_code == 403
        assert tenant_a.post(f"/ai/delegations/{gid}/revoke").status_code == 200
        after = tenant_a.post("/ai/decisions", proposal("req-2")).json()
        assert after["reason_codes"] == ["delegation_revoked"] and after["local_effect"] is None


@pytest.mark.security
def test_concurrent_requests_at_the_last_budget_unit_let_exactly_one_through(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with tenant_a.conn() as c:
        c.exec_driver_sql("UPDATE ai_delegations SET budget_calls = 3, calls_used = 2 WHERE external_id = 'grant-01'")
    results: list[str] = []

    def call(i: int) -> None:
        with tenant_conn(tenant_a.app, tenant_a.id) as c:
            r = service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(proposal("req-1", request_id=f"race-{i}")))
            results.append(r["outcome"] + ":" + r["reason_codes"][0])
    threads = [threading.Thread(target=call, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["ALLOW:within_delegation"] + ["DENY:budget_exhausted"] * 5
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == 3
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id LIKE 'race-%'") == 1


@pytest.mark.security
def test_a_request_id_used_again_for_a_different_request_is_refused_and_charges_and_runs_nothing(tenant_a):
    """Answered as a repeat, the second request would be allowed on the first one's budget unit, without limit."""
    seed(tenant_a, gateway="OBSERVE")
    with mode(tenant_a, "LOCAL_ENFORCE"):
        first = tenant_a.post("/ai/decisions", proposal("req-1", request_id="same-id")).json()
        assert first["outcome"] == "ALLOW" and first["local_effect"]["kind"]
        with tenant_a.conn() as c:
            used = scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'")
            decisions = scalar(c, "SELECT count(*) FROM ai_decisions")
        for other in (proposal("req-2", request_id="same-id"),                               # another tool and action
                      proposal("req-1", request_id="same-id", resource_ref="rate-sheet-public"),  # another resource
                      proposal("req-3", request_id="same-id")):                              # one that would be held for review
            r = tenant_a.post("/ai/decisions", other)
            assert (r.status_code, r.json()["error"]["code"]) == (409, "request_id_reused")
        # The identical request is still a repeat: answered, not run again, not charged again.
        again = tenant_a.post("/ai/decisions", proposal("req-1", request_id="same-id")).json()
        assert again["outcome"] == "ALLOW" and "already_performed" in again["reason_codes"]
        # Leaving the resource out does not get past the grant's resources.
        bare = {k: v for k, v in proposal("req-1", request_id="no-resource").items() if k != "resource_ref"}
        assert tenant_a.post("/ai/decisions", bare).json()["reason_codes"] == ["resource_not_named"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-01'") == used
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id IN ('same-id', 'no-resource')") == 1
        assert scalar(c, "SELECT count(*) FROM ai_decisions") == decisions + 2


def test_a_repeat_of_the_request_that_used_the_last_call_is_not_denied_for_the_budget(tenant_a):
    seed(tenant_a)
    grant = next(d for d in demo.inventory(datetime.now(UTC))["delegations"] if d["external_id"] == "grant-01")
    one_call = {"data_label": "synthetic", "agents": [], "tools": [], "resources": [], "destinations": [],
                "delegations": [{**grant, "external_id": "grant-one", "task_ref": "one-task", "budget_calls": 1}]}
    assert tenant_a.post("/ai/inventory", one_call, role="tenant_admin").status_code == 201
    ask = lambda rid: proposal("req-1", request_id=rid, delegation_ref="grant-one", task_ref="one-task", run_id="run-one")   # noqa: E731
    with mode(tenant_a, "LOCAL_ENFORCE"):
        with tenant_a.conn() as c:
            alerts = scalar(c, "SELECT count(*) FROM alerts")
        first = tenant_a.post("/ai/decisions", ask("one-1")).json()
        assert first["outcome"] == "ALLOW" and first["local_effect"] is not None and first["policy_version"] == "ai-authz-2026.12.7"
        again = tenant_a.post("/ai/decisions", ask("one-1")).json()
        assert (again["outcome"], again["alert_id"]) == ("ALLOW", None) and "already_performed" in again["reason_codes"]
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT count(*) FROM alerts") == alerts                        # the repeat raised nothing
        assert again["local_effect"]["id"] == first["local_effect"]["id"]
        # Any other request under the used-up budget is denied as before, and so is the repeat once the delegation is revoked.
        other = tenant_a.post("/ai/decisions", ask("one-2")).json()
        assert (other["outcome"], other["reason_codes"]) == ("DENY", ["budget_exhausted"])
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-one'") == 1
            assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id LIKE 'one-%'") == 1
            gid = scalar(c, "SELECT id FROM ai_delegations WHERE external_id = 'grant-one'")
        assert tenant_a.post(f"/ai/delegations/{gid}/revoke", role="tenant_admin").status_code == 200
        assert tenant_a.post("/ai/decisions", ask("one-1")).json()["reason_codes"] == ["delegation_revoked"]
    # The pure decision: the flag lifts the budget check and nothing else.
    with tenant_a.conn() as c:
        facts, _ = service.resolve(c, tenant_a.id, ProposalIn.model_validate(proposal("req-1", request_id="one-pure")), datetime.now(UTC))
    spent = dataclasses.replace(facts, grant=dataclasses.replace(facts.grant, calls_used=facts.grant.budget_calls))
    assert D.decide(spent).reason_codes[0] == "budget_exhausted"
    assert D.decide(dataclasses.replace(spent, already_performed=True)).outcome == "ALLOW"
    assert D.decide(dataclasses.replace(spent, already_performed=True, agent_paused=True)).outcome == "DENY"


# ---- review ----------------------------------------------------------------------------------------------
@pytest.mark.security
def test_review_releases_one_identical_request_once_and_never_the_reviewers_own(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with mode(tenant_a, "LOCAL_ENFORCE"):
        held = tenant_a.post("/ai/decisions", proposal("req-3")).json()
        assert held["outcome"] == "REQUIRE_REVIEW" and held["what_happened"] == "held for review locally" and held["local_effect"] is None
        rid, ver = held["review"]["id"], held["review"]["version"]
        ok = {"decision": "approve", "expected_version": ver}
        # Asked again while the review is open (an agent retrying): it waits on the same review, the queue does not grow.
        retry = tenant_a.post("/ai/decisions", proposal("req-3")).json()
        assert retry["outcome"] == "REQUIRE_REVIEW" and retry["review"]["id"] == rid and retry["decision_id"] != held["decision_id"]
        # The same request under the same id from another person is a review of its own: nobody decides what they asked.
        theirs = tenant_a.post("/ai/decisions", proposal("req-3"), role="tenant_admin").json()
        assert theirs["review"]["id"] != rid
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT count(*) FROM ai_reviews") == 2
        assert tenant_a.post(f"/ai/reviews/{theirs['review']['id']}/decision", {"decision": "reject", "expected_version": 1}, role="approver").status_code == 200
        assert tenant_a.post(f"/ai/reviews/{rid}/decision", ok).status_code == 403                        # an analyst may not review
        own = tenant_a.post("/ai/decisions", proposal("req-3", request_id="req-3-admin"), role="tenant_admin").json()
        self_review = tenant_a.post(f"/ai/reviews/{own['review']['id']}/decision", {"decision": "approve", "expected_version": 1}, role="tenant_admin")
        assert self_review.status_code == 403 and self_review.json()["error"]["code"] == "self_review"
        assert tenant_a.post(f"/ai/reviews/{rid}/decision", {**ok, "expected_version": ver + 1}, role="approver").status_code == 409
        approved = tenant_a.post(f"/ai/reviews/{rid}/decision", ok, role="approver")
        assert approved.status_code == 200 and approved.json()["status"] == "approved"
        assert tenant_a.post(f"/ai/reviews/{rid}/decision", ok, role="approver").status_code == 409          # decided once
        with tenant_a.conn() as c:                                          # the approval itself ran nothing
            assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 0
        # A changed destination is a different request: the approval does not cover it.
        # Under the same id it is refused outright; under a new id it is decided by itself.
        assert tenant_a.post("/ai/decisions", proposal("req-3", destination_ref="recipient-unknown")).json()["error"]["code"] == "request_id_reused"
        moved = tenant_a.post("/ai/decisions", proposal("req-3", request_id="req-3-moved", destination_ref="recipient-unknown")).json()
        assert moved["outcome"] == "DENY" and moved["reason_codes"] == ["destination_not_approved"]
        other_id = tenant_a.post("/ai/decisions", proposal("req-3", request_id="req-3-again")).json()
        assert other_id["outcome"] == "REQUIRE_REVIEW"
        # The identical request is decided afresh, runs once, and uses the approval up.
        released = tenant_a.post("/ai/decisions", proposal("req-3")).json()
        assert released["outcome"] == "ALLOW" and released["reason_codes"] == ["approved_after_review"]
        assert released["local_effect"]["kind"] == "message_held_in_demo_outbox"
        replay = tenant_a.post("/ai/decisions", proposal("req-3")).json()
        assert replay["outcome"] == "REQUIRE_REVIEW" and replay["local_effect"] is None
        # Facts that change after approval are checked again: a second approved request fails once the grant is revoked.
        second = tenant_a.post(f"/ai/reviews/{other_id['review']['id']}/decision", {"decision": "approve", "expected_version": 1}, role="approver")
        assert second.status_code == 200
        gid = next(d["id"] for d in tenant_a.get("/ai/delegations").json()["items"] if d["external_id"] == "grant-01")
        tenant_a.post(f"/ai/delegations/{gid}/revoke")
        assert tenant_a.post("/ai/decisions", proposal("req-3", request_id="req-3-again")).json()["reason_codes"] == ["delegation_revoked"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects") == 1
        assert scalar(c, "SELECT count(*) FROM ai_reviews WHERE consumed_at IS NOT NULL") == 1


@pytest.mark.security
def test_two_reviewers_deciding_at_once_leave_one_decision_and_one_audit_entry(tenant_a):
    """An approver and an administrator open the same held request and decide it in the same moment, differently."""
    seed(tenant_a, gateway="OBSERVE")
    with mode(tenant_a, "LOCAL_ENFORCE"):
        held = tenant_a.post("/ai/decisions", proposal("req-3")).json()
    rid, ver = held["review"]["id"], held["review"]["version"]
    tenant_a.h("approver"), tenant_a.h("tenant_admin")                     # both people exist
    start, results = threading.Barrier(2), {}

    def decide(role: str, decision: str) -> None:
        try:
            with tenant_conn(tenant_a.app, tenant_a.id) as c:
                start.wait(timeout=10)
                row = service.decide_review(c, tenant_a.id, tenant_a.users[role], rid,
                                            AiReviewDecision(decision=decision, expected_version=ver))
                results[role] = row["status"]
        except service.AiError as e:
            results[role] = e.code
    threads = [threading.Thread(target=decide, args=a) for a in (("approver", "approve"), ("tenant_admin", "reject"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # Whoever came second waited for the first, then found the request decided: never two decisions, never a lost one.
    assert sorted(results.values()) in (["already_decided", "approved"], ["already_decided", "rejected"])
    winner = next(role for role, v in results.items() if v != "already_decided")
    with tenant_a.conn() as c:
        row = c.exec_driver_sql("SELECT status, reviewed_by::text, version FROM ai_reviews WHERE id = %s", (rid,)).one()
        assert (row[0], row[1], row[2]) == (results[winner], tenant_a.users[winner], ver + 1)
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action LIKE 'ai.review.%' AND object_id = :r", r=rid) == 1


# ---- events ----------------------------------------------------------------------------------------------
@pytest.mark.security
def test_events_are_idempotent_conflicts_are_quarantined_and_no_payload_is_kept(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    canary = "CANARY-7f3a-secret-prompt-text"
    with tenant_a.conn() as c:
        ev = demo.events(demo.anchor(c))
    conflicting = {**ev[2], "action": "draft.store"}                         # same id, different content
    with_payload = {**ev[3], "event_id": "evt-payload", "prompt": canary}    # an unknown field: rejected whole
    bad_type = {**ev[3], "event_id": "evt-badtype", "event_type": "shell.exec"}
    r = tenant_a.post("/ai/events/batches", {"events": [ev[2], conflicting, with_payload, bad_type, {"event_id": canary}]})
    assert r.status_code == 201 and r.json() == {"accepted": 0, "duplicates": 1, "conflicts": 1, "quarantined": 3}
    assert tenant_a.post("/ai/events/batches", {"events": [ev[2]]}, role="viewer").status_code == 403
    assert tenant_a.post("/ai/events/batches", {"events": []}).status_code == 422
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT body->>'action' FROM ai_events WHERE event_id = 'evt-0002'") == "load.read"   # the first is kept
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.event.conflict'") == 1
        dump = str(rows(c, "SELECT * FROM quarantine")) + str(rows(c, "SELECT * FROM ai_events")) + str(rows(c, "SELECT reason FROM audit_log"))
        kinds = {q["kind"] for q in rows(c, "SELECT kind FROM quarantine")}
    assert kinds == {"invalid_ai_event", "conflicting_ai_event"}
    # The rejected field's name is kept, its value is not. The one record whose own id was the canary keeps that id.
    assert "'prompt'" in dump and dump.count(canary) == 1 and f"'event_id': '{canary}'" in dump
    # A late event for an earlier time is stored with its own time and its ingestion time.
    late = demo._event(77, "run.ended", datetime.now(UTC) - timedelta(minutes=5))
    assert tenant_a.post("/ai/events/batches", {"events": [late]}).json()["accepted"] == 1
    run = tenant_a.get("/ai/runs/run-42").json()
    assert run["run"]["status"] == "ended" and "no_run_end" not in [g["code"] for g in run["gaps"]]


# ---- isolation ---------------------------------------------------------------------------------------------
@pytest.mark.security
def test_two_tenants_with_identical_external_ids_never_see_each_other(tenant_a, tenant_b, engines):
    seed(tenant_a)
    seed(tenant_b, gateway="OBSERVE")                                       # same ids, no decisions
    with tenant_a.conn() as c:
        ids = {k: str(scalar(c, f"SELECT id FROM {t} LIMIT 1")) for k, t in  # noqa: S608
               (("assets", "ai_agents"), ("decisions", "ai_decisions"), ("reviews", "ai_reviews"), ("delegations", "ai_delegations"))}
    for path in (f"/ai/assets/{ids['assets']}", f"/ai/decisions/{ids['decisions']}"):
        assert tenant_a.get(path).status_code == 200 and tenant_b.get(path).status_code == 404
    assert tenant_b.post(f"/ai/reviews/{ids['reviews']}/decision", {"decision": "approve", "expected_version": 1}, role="approver").status_code == 404
    assert tenant_b.post(f"/ai/delegations/{ids['delegations']}/revoke").status_code == 404
    for path in ("/ai/decisions", "/ai/reviews"):
        assert tenant_b.get(path).json()["items"] == [] and len(tenant_a.get(path).json()["items"]) > 0
    b_run = tenant_b.get("/ai/runs/run-42").json()                          # the same run id is tenant B's own run
    assert b_run["decisions"] == [] and [g["code"] for g in b_run["gaps"]].count("request_without_decision") == 4
    assert len(tenant_a.get("/ai/runs").json()["items"]) == len(tenant_b.get("/ai/runs").json()["items"]) == 2
    # A resource only tenant A has cannot be named by tenant B.
    with tenant_a.conn() as c:
        c.exec_driver_sql("INSERT INTO ai_resources (tenant_id, external_id, name, kind, classification) VALUES (%s, 'only-a', 'x', 'doc', 'public')", (tenant_a.id,))
    with mode(tenant_b, "LOCAL_ENFORCE"):
        r = tenant_b.post("/ai/decisions", proposal("req-1", resource_ref="only-a")).json()
    assert r["reason_codes"] == ["resource_unknown"]
    # Without a tenant setting the application role reads nothing from any of the new tables, and cannot rewrite a decision.
    _, app = engines
    with app.begin() as c:
        for t in ("ai_agents", "ai_tools", "ai_resources", "ai_destinations", "ai_delegations", "ai_runs", "ai_events",
                  "ai_decisions", "ai_reviews", "ai_fixture_effects"):
            assert c.exec_driver_sql(f"SELECT count(*) FROM {t}").scalar() == 0            # noqa: S608
    for stmt in ("UPDATE ai_decisions SET outcome = 'ALLOW'", "DELETE FROM ai_decisions", "UPDATE ai_events SET event_type = 'x'",
                 "DELETE FROM ai_fixture_effects"):
        with pytest.raises(Exception, match="permission denied"), tenant_a.conn() as c:
            c.exec_driver_sql(stmt)
    assert all(r.methods <= {"GET", "POST"} for r in ai_routes.router.routes)


# ---- investigation to verified simulation ---------------------------------------------------------------------
def test_denied_proposal_becomes_an_incident_and_a_plan_that_ends_in_verified_simulation(tenant_a):
    seed(tenant_a)
    tenant_a.drain()
    alert = next(a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"].startswith("ai-04"))
    inc = tenant_a.post("/incidents", {"title": "Dispatch assistant proposed a restricted send (synthetic)", "severity": "high",
                                       "alert_ids": [alert["id"]]})
    assert inc.status_code == 201, inc.text
    agent = tenant_a.get("/ai/assets").json()["items"][0]
    assert {s["external_id"] for s in tenant_a.get(f"/ai/assets/{agent['id']}").json()["services"]} == {"svc-broker-messaging", "svc-load-board"}
    plan = tenant_a.post("/plans", {"incident_id": inc.json()["id"], "action_type": "pause_agent_workflow_review",
                                    "target_asset_ids": [agent["asset_id"]], "rationale": "Review pausing the dispatch assistant after a denied restricted send.",
                                    "expected_outcome": "A second person reviews the simulated impact.",
                                    "rollback_description": "Nothing is paused; nothing to roll back.", "idempotency_key": "ai-pause-0001"}).json()
    assert plan["state"] == "VALIDATED", plan
    plan = tenant_a.post(f"/plans/{plan['id']}/simulate").json()
    sim = plan["simulation_summary"]
    assert plan["state"] == "REVIEW_REQUIRED" and sim["executed"] is False and sim["external_changes"] == "none"
    names = {a["name"]: a["impact"] for a in sim["impact"]["affected"]}
    assert "Freight booking (synthetic)" in names and "Load board (synthetic)" in names
    self_approve = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]})
    assert self_approve.status_code == 403
    done = tenant_a.post(f"/plans/{plan['id']}/review", {"decision": "approve", "digest": plan["approval_digest"]}, role="approver").json()
    assert done["plan"]["state"] == "VERIFIED_SIMULATION" and done["plan"]["state"] not in FUTURE_EXECUTION_STATES
    with tenant_a.conn() as c:                                              # the plan paused nothing: the agent is as it was
        assert scalar(c, "SELECT status FROM ai_agents") == "active"


def test_an_agent_is_last_seen_at_the_latest_stored_event_whatever_the_order_within_a_batch(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with tenant_a.conn() as c:
        base = demo.events(demo.anchor(c))[2]
        before = scalar(c, "SELECT last_seen_at FROM ai_agents WHERE external_id = 'dispatch-assistant'")
    later = [before + timedelta(minutes=m) for m in (5, 9, 7)]            # the newest is in the middle of the batch
    ev = [{**base, "event_id": f"seen-{i}", "request_id": f"seen-req-{i}", "occurred_at": t.isoformat()} for i, t in enumerate(later)]
    unknown = {**ev[0], "event_id": "seen-unknown", "agent_ref": "not-in-inventory", "occurred_at": (before + timedelta(hours=1)).isoformat()}
    assert tenant_a.post("/ai/events/batches", {"events": [*ev, unknown]}).json()["accepted"] == 4
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT last_seen_at FROM ai_agents WHERE external_id = 'dispatch-assistant'") == later[1]
        assert scalar(c, "SELECT count(*) FROM ai_agents WHERE last_seen_at > :t", t=later[1]) == 0
    # An older event stored afterwards, or a repeat, does not move it back.
    old = {**base, "event_id": "seen-old", "request_id": "seen-req-old", "occurred_at": (before - timedelta(days=1)).isoformat()}
    assert tenant_a.post("/ai/events/batches", {"events": [old, ev[1]]}).json() == {"accepted": 1, "duplicates": 1, "conflicts": 0, "quarantined": 0}
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT last_seen_at FROM ai_agents WHERE external_id = 'dispatch-assistant'") == later[1]


def test_a_batch_stored_in_sets_leaves_what_the_same_events_one_by_one_leave(tenant_a, tenant_b):
    """Owner decision of 2026-12-29: events are stored in sets. The reference is the same events sent one at a time."""
    for t in (tenant_a, tenant_b):
        with t.conn() as c:
            demo.seed_freight(c, t.id, t.users["analyst"], "SHADOW")
    t0 = datetime.now(UTC) + timedelta(minutes=5)
    at = lambda k: t0 + timedelta(seconds=k)  # noqa: E731
    ev = lambda n, kind, k, run, **x: {**demo._event(n, kind, at(k), run=run), **x}  # noqa: E731
    bare = lambda n, k, run: {"schema_version": demo.AI_EVENT_SCHEMA, "event_id": f"evt-{n:04d}", "source_id": demo.SOURCE,  # noqa: E731
                              "event_type": "tool.requested", "occurred_at": at(k).isoformat(), "run_id": run}
    batch = [
        bare(700, 1, "run-new-a"),                                               # a run first seen without an agent: "unknown"
        ev(701, "tool.requested", 2, "run-new-a", agent_ref="not-in-inventory", task_ref="task-first", trace_id=None),
        ev(702, "run.started", 9, "run-new-a", task_ref="task-second", parent_run_id="run-42"),
        ev(703, "run.started", 3, "run-new-a"),                                   # a second, earlier start: the last reported wins
        ev(704, "run.ended", 20, "run-new-a"),
        ev(705, "tool.requested", 21, "run-new-a"),                               # after the end: the run stays ended
        ev(706, "tool.requested", 4, "run-42", delegation_ref="grant-other"),     # an existing run keeps what it had
        ev(707, "run.ended", 30, "run-43"),
        ev(703, "run.started", 3, "run-new-a"),                                   # an identical repeat inside the batch
        ev(704, "run.ended", 99, "run-new-a"),                                    # the same id with other content: a conflict
        {"schema_version": demo.AI_EVENT_SCHEMA, "event_id": "evt-bad"},            # unreadable
        bare(708, 5, "run-new-b"),
        {**bare(709, 6, "run-new-b"), "agent_ref": "unknown"},
        ev(710, "tool.result_observed", 7, "run-new-b", request_id="obs-b", destination_ref="recipient-unknown"),
        {k: v for k, v in bare(711, 8, "run-none").items() if k != "run_id"},     # an event that names no run
    ]
    with tenant_a.conn() as c:
        whole = service.import_events(c, tenant_a.id, None, batch)
    single = {"accepted": 0, "duplicates": 0, "conflicts": 0, "quarantined": 0}
    with tenant_b.conn() as c:
        for e in batch:
            for k, v in service.import_events(c, tenant_b.id, None, [e]).items():
                single[k] += v
    assert whole == single == {"accepted": 12, "duplicates": 1, "conflicts": 1, "quarantined": 1}

    def left(t):
        with t.conn() as c:
            # The seed dated its own runs when it ran, so their start is compared only for the runs this batch made.
            runs = rows(c, """SELECT r.external_id, r.trace_id, a.external_id AS agent, r.agent_ref, r.task_ref, r.delegation_ref, r.parent_run_ref,
                                     CASE WHEN r.external_id LIKE 'run-new-%' THEN r.started_at END AS started_at, r.ended_at, r.status, r.version
                              FROM ai_runs r LEFT JOIN ai_agents a ON a.id = r.agent_id ORDER BY r.external_id""")
            events = rows(c, """SELECT source_id, event_id, schema_version, event_type, occurred_at, run_ref, trace_id, request_id, agent_ref,
                                       body, content_sha256 FROM ai_events WHERE event_id LIKE 'evt-07%' ORDER BY source_id, event_id""")
            seen = rows(c, "SELECT external_id, last_seen_at FROM ai_agents ORDER BY external_id")
            alerts = rows(c, "SELECT rule_id, severity, evidence->'events' AS events FROM alerts WHERE rule_id LIKE 'ai-01%'")
            quarantined = rows(c, "SELECT kind, raw_sha256 FROM quarantine ORDER BY kind, raw_sha256")
            conflicts = scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.event.conflict'")
        return runs, events, seen, alerts, quarantined, conflicts

    a, b = left(tenant_a), left(tenant_b)
    assert a == b
    new_a = next(r for r in a[0] if r["external_id"] == "run-new-a")
    assert (new_a["agent_ref"], new_a["agent"], new_a["task_ref"], new_a["status"], new_a["version"]) == ("not-in-inventory", "dispatch-assistant",
                                                                                                       "task-first", "ended", 6)
    assert new_a["started_at"] == at(3) and new_a["ended_at"] == at(20) and new_a["parent_run_ref"] == "run-42"
    assert next(r for r in a[0] if r["external_id"] == "run-new-b")["agent_ref"] == "dispatch-assistant"
    assert len(a[3]) == 1                                                          # the reported result raised its AI-01 alert either way


def test_a_delegation_that_states_a_rate_denies_the_request_beyond_it_and_allows_again_a_minute_later(tenant_a):
    seed(tenant_a)
    grant = next(d for d in demo.inventory(datetime.now(UTC))["delegations"] if d["external_id"] == "grant-01")
    rated = {"data_label": "synthetic", "agents": [], "tools": [], "resources": [], "destinations": [],
             "delegations": [{**grant, "external_id": "grant-rated", "task_ref": "rated-task", "max_calls_per_minute": 2, "budget_calls": 50}]}
    assert tenant_a.post("/ai/inventory", rated, role="tenant_admin").status_code == 201
    for bad in (0, 601, 1.5, "2"):
        body = {**rated, "delegations": [{**rated["delegations"][0], "max_calls_per_minute": bad}]}
        assert tenant_a.post("/ai/inventory", body, role="tenant_admin").status_code == 422, bad
    ask = lambda rid, **over: proposal("req-1", request_id=rid, delegation_ref="grant-rated", task_ref="rated-task", run_id="run-rated", **over)   # noqa: E731
    with mode(tenant_a, "LOCAL_ENFORCE"):
        with tenant_a.conn() as c:
            alerts = scalar(c, "SELECT count(*) FROM alerts")
        assert [tenant_a.post("/ai/decisions", ask(f"rate-{i}")).json()["outcome"] for i in (1, 2)] == ["ALLOW", "ALLOW"]
        third = tenant_a.post("/ai/decisions", ask("rate-3")).json()
        assert (third["outcome"], third["reason_codes"], third["local_effect"], third["alert_id"]) == ("DENY", ["rate_limit_exceeded"], None, None)
        assert third["trusted_facts"]["rate_per_minute"] == 2
        # A repeat of an allowed request is answered as before and is not a new call; a delegation without a rate is not limited.
        assert tenant_a.post("/ai/decisions", ask("rate-1")).json()["outcome"] == "ALLOW"
        assert tenant_a.post("/ai/decisions", proposal("req-1", request_id="rate-free")).json()["outcome"] == "ALLOW"
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT calls_used FROM ai_delegations WHERE external_id = 'grant-rated'") == 2     # the denied one used no budget
            assert scalar(c, "SELECT count(*) FROM alerts") == alerts                                            # and raised no alert
            # A minute later the window is empty again: judged at the decision, no job resets anything.
            later = datetime.now(UTC) + timedelta(seconds=61)
            facts, _ = service.resolve(c, tenant_a.id, ProposalIn.model_validate(ask("rate-4")), later)
            assert facts.calls_last_minute == 0 and D.decide(facts).outcome == "ALLOW"
            # The stated rate is part of the delegation's recorded limits.
            state = scalar(c, "SELECT state FROM ai_delegation_revisions WHERE external_id = 'grant-rated' ORDER BY seq DESC LIMIT 1")
            assert state["max_calls_per_minute"] == 2
            assert "max_calls_per_minute" not in scalar(c, "SELECT state FROM ai_delegation_revisions WHERE external_id = 'grant-01' ORDER BY seq DESC LIMIT 1")


@pytest.mark.security
def test_concurrent_requests_at_a_stated_rate_let_exactly_that_many_through(tenant_a):
    seed(tenant_a, gateway="OBSERVE")
    with tenant_a.conn() as c:
        c.exec_driver_sql("UPDATE ai_delegations SET max_calls_per_minute = 2, budget_calls = 50 WHERE external_id = 'grant-01'")
    results: list[str] = []
    now = datetime.now(UTC) + timedelta(minutes=5)                          # a window that holds none of the seed's decisions

    def call(i: int) -> None:
        with tenant_conn(tenant_a.app, tenant_a.id) as c:
            r = service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(proposal("req-1", request_id=f"rate-race-{i}")), now=now)
            results.append(r["outcome"] + ":" + r["reason_codes"][0])
    threads = [threading.Thread(target=call, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["ALLOW:within_delegation"] * 2 + ["DENY:rate_limit_exceeded"] * 4
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id LIKE 'rate-race-%'") == 2


def test_collector_figures_are_bounded_per_source_and_say_when_the_window_is_reached(tenant_a, monkeypatch):
    seed(tenant_a)
    now = datetime.now(UTC)

    def ev(source, i, kind="tool.requested", minutes=0):
        return {"schema_version": "ai.event.v1", "event_id": f"w-{source}-{i}", "source_id": source, "event_type": kind,
                "occurred_at": (now - timedelta(minutes=minutes, seconds=60 - i)).isoformat(), "trace_id": "w-trace", "run_id": "w-run",
                "agent_ref": "dispatch-assistant"}
    batch = [ev("window-a", 0, "sensor.heartbeat", minutes=3)] + [ev("window-a", i) for i in range(1, 6)] + [ev("window-b", i) for i in range(2)]
    with tenant_a.conn() as c:
        assert service.import_events(c, tenant_a.id, tenant_a.users["analyst"], batch)["accepted"] == 8
        whole = {s["source_id"]: s for s in service.coverage(c, now)["sources"]}
        assert (whole["window-a"]["events"], whole["window-a"]["events_window_reached"], whole["window-b"]["events"]) == (6, False, 2)
        assert whole["window-a"]["state"] == "reporting" and whole["window-b"]["state"] == "no_heartbeat"
        monkeypatch.setattr(service, "SOURCE_WINDOW", 3)
        cut = service.coverage(c, now)
        a, b = (next(s for s in cut["sources"] if s["source_id"] == k) for k in ("window-a", "window-b"))
        assert (a["events"], a["events_window_reached"]) == (3, True) and (b["events"], b["events_window_reached"]) == (2, False)
        # What is not a count is still of all stored events: the heartbeat lies outside the newest three and is found.
        assert a["last_heartbeat_at"] == whole["window-a"]["last_heartbeat_at"] and a["last_event_at"] == whole["window-a"]["last_event_at"]
        assert a["state"] == "reporting" and cut["source_window"] == 3 and "newest 3 events" in cut["source_window_means"]
        assert [s["source_id"] for s in cut["sources"]] == sorted(s["source_id"] for s in cut["sources"])           # every source, in order
        assert {"window-a", "window-b", "demo-collector"} <= {s["source_id"] for s in cut["sources"]}


def _unbounded_event_reads(sql: str) -> list[str]:
    """Places where a statement reads ai_events with no condition: not followed by WHERE, a join, or ORDER BY ... LIMIT."""
    import re
    q, out = " ".join(sql.split()), []
    for m in re.finditer(r"FROM ai_events(?: (?!WHERE|JOIN|ORDER|GROUP|LIMIT|ON|CROSS)\w+)?\s*(.*?)(?=FROM ai_events|$)", q):
        if not re.match(r"(WHERE|JOIN|ORDER BY \w+(\.\w+)?,? ?[\w. ,]*LIMIT)", m.group(1)):
            out.append(q[max(0, m.start() - 40):m.start() + 80])
    return out


def test_no_statement_in_the_packages_groups_every_decision_of_a_tenant():
    """Measured at a million decisions: grouping all of them for each agent's first day took 0.7 s of one read."""
    import ast
    import pathlib
    import re
    grouped = re.compile(r"FROM ai_decisions( \w+)? GROUP BY")
    assert grouped.search("SELECT agent_ref, min(decided_at) FROM ai_decisions GROUP BY 1")            # the statement that was removed
    assert not grouped.search("SELECT agent_ref, count(*) FROM ai_decisions WHERE decided_at >= :a GROUP BY 1")
    found = []
    for p in sorted((pathlib.Path(__file__).resolve().parents[1] / "packages").rglob("*.py")):
        for node in ast.walk(ast.parse(p.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and grouped.search(" ".join(node.value.split())):
                found.append(f"{p.name}:{node.lineno}")
    assert found == []


def test_rule_evaluation_and_the_component_view_look_the_inventory_up_by_name():
    """Both used to read "the first 5,000 agents" (and destinations, documents, restricted records) and compare events
    with that: in a larger tenant every agent beyond them looked absent from the inventory. They now ask for the names
    the events or components use, as the alerting path does."""
    import inspect
    import re

    from packages.aigov import rules, supply
    cut = re.compile(r"FROM ai_(agents|destinations|destination_revisions|resources|documents)\b(?![^\"]*ANY\(:r\))[^\"]*LIMIT \d+")
    for fn in (rules.evaluate, supply.view):
        src = " ".join(inspect.getsource(fn).split())
        assert not cut.search(src), fn.__name__
        assert "external_id = ANY(:r)" in src
    # The check sees the old form.
    assert cut.search('rows(conn, "SELECT external_id FROM ai_agents LIMIT 5000")')


def test_no_statement_in_the_packages_reads_every_ai_event_of_a_tenant():
    """Measured at a million events: a GROUP BY over all of a tenant's AI events made three reads take one to two seconds."""
    import ast
    import pathlib
    # The check itself sees the statements that were removed, and passes the bounded forms.
    assert _unbounded_event_reads("SELECT source_id, count(*) FROM ai_events GROUP BY source_id")
    assert _unbounded_event_reads("SELECT agent_ref, min(occurred_at) FROM ai_events e GROUP BY 1")
    assert not _unbounded_event_reads("SELECT 1 FROM ai_events e WHERE e.source_id = :s ORDER BY e.occurred_at DESC LIMIT 1")
    assert not _unbounded_event_reads("(SELECT source_id FROM ai_events ORDER BY source_id LIMIT 1)")
    found = []
    for p in sorted((pathlib.Path(__file__).resolve().parents[1] / "packages").rglob("*.py")):
        for node in ast.walk(ast.parse(p.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "FROM ai_events" in " ".join(node.value.split()):
                found += [f"{p.name}:{node.lineno}: {x}" for x in _unbounded_event_reads(node.value)]
    assert found == []
