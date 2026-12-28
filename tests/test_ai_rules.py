"""AI rules evaluated read-only over stored records: each evaluated rule has a positive fixture and its guard,
nothing is written, and what cannot be decided is said to be undecided."""
from datetime import UTC, datetime, timedelta

import pytest

from packages.aigov import demo, observed, rules, service
from packages.aigov.contracts import AiInventoryImport, ProposalIn
from packages.core.db import execute, rows, scalar

SHADOW = {"AI-03", "AI-05", "AI-06", "AI-07", "AI-08", "AI-09", "AI-10", "AI-11", "AI-12", "AI-16"}
ABSENT = {"AI-13", "AI-14", "AI-15"}
COUNTED = ("alerts", "ai_decisions", "ai_events", "ai_reviews", "ai_fixture_effects", "audit_log", "alert_labels", "outbox")


def seed(t, gateway="LOCAL_ENFORCE"):
    with t.conn() as c:
        return demo.seed_freight(c, t.id, t.users["analyst"], gateway)


def by_id(result):
    return {r["id"]: r for r in result["rules"]}


def later(minutes):
    return datetime.now(UTC) + timedelta(minutes=minutes)


def test_catalog_lists_all_sixteen_rules_and_says_which_are_not_evaluated(tenant_a):
    cat = tenant_a.get("/ai/rules", role="viewer").json()
    got = {r["id"]: r for r in cat["rules"]}
    assert list(got) == [f"AI-{n:02d}" for n in range(1, 17)] and cat["rules_version"] == rules.RULES_VERSION
    assert {i for i, r in got.items() if r["status"] == "shadow"} == SHADOW
    assert {i for i, r in got.items() if r["status"] == "alerting"} == {"AI-01", "AI-02", "AI-04"}
    assert {i for i, r in got.items() if r["status"] == "not_evaluated"} == ABSENT and all(got[i]["missing"] for i in ABSENT)
    assert all(r["owner"] == "unassigned" for r in got.values()) and got["AI-01"]["revision"] == 3 and got["AI-02"]["revision"] == 1           # nobody has accepted a rule
    assert all(r["guard"] and r["triage"] and r["false_positives"] and r["dedup"] for i, r in got.items() if i not in ABSENT)


@pytest.mark.security
def test_evaluating_the_scenario_finds_what_the_records_support_and_writes_nothing(tenant_a, tenant_b):
    seed(tenant_a)
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in COUNTED}                     # noqa: S608 - constant names
    res = tenant_a.get("/ai/rules/evaluate", role="viewer").json()
    r = by_id(res)
    assert res["complete"] is True and "writes no alert" in res["note"]
    # Decision-based rules: a refused attempt, worded as one.
    assert [f["refs"].get("alert_id") is not None for f in r["AI-04"]["findings"]] == [True]
    assert "refused attempt, not observed use" in r["AI-04"]["findings"][0]["text"] and r["AI-04"]["findings"][0]["basis"] == "denied_attempt"
    assert r["AI-02"]["state"] == "no_finding" and r["AI-02"]["examined"] == 9
    assert ["delegation_expired" in f["text"] for f in r["AI-03"]["findings"]] == [True]
    assert sorted(f["dedup_key"].split(":")[2] for f in r["AI-06"]["findings"]) == ["tool_unregistered", "tool_version_not_approved"]
    assert r["AI-09"]["state"] == "no_finding" and r["AI-11"]["state"] == "no_finding"
    # AI-01: the destination was first recorded after the reported event, so no policy for it stood at the time.
    assert r["AI-01"]["state"] == "insufficient_evidence" and r["AI-01"]["findings"] == []
    assert "first recorded after this event" in r["AI-01"]["insufficient"][0]["text"]
    # AI-10: the result reported for the denied request; the one for the allowed request is not a finding.
    assert [f["dedup_key"] for f in r["AI-10"]["findings"]] == ["AI-10:req-7"] and "neither shows" in r["AI-10"]["findings"][0]["text"]
    # AI-05: order in time only, low confidence.
    f5 = r["AI-05"]["findings"]
    assert len(f5) == 1 and f5[0]["confidence"] == "low" and f5[0]["refs"]["document"] == "doc-rev-03" and "does not show" in f5[0]["text"]
    # AI-16: the partial run is a coverage finding; the collector reported a heartbeat a minute ago.
    assert [f["dedup_key"] for f in r["AI-16"]["findings"]] == ["AI-16:run:run-43"]
    assert all(r[i]["state"] == "not_evaluated" and r[i]["reason"] for i in ABSENT)
    with tenant_a.conn() as c:
        assert {t: scalar(c, f"SELECT count(*) FROM {t}") for t in COUNTED} == before               # noqa: S608
    # Another tenant: nothing examined, which is not the same as no finding.
    other = by_id(tenant_b.get("/ai/rules/evaluate").json())
    assert all(other[i]["state"] == "nothing_examined" and other[i]["findings"] == [] for i in SHADOW | {"AI-01", "AI-02", "AI-04"})
    assert tenant_a.get("/ai/rules/evaluate", params={"hours": 1000}).status_code == 422


def test_observed_destination_is_judged_only_against_a_record_that_stood_at_the_time(tenant_a):
    seed(tenant_a)
    at = later(1)
    obs = lambda n, dest, **kw: demo._event(n, "tool.result_observed", at, request_id=f"obs-{n}", destination_ref=dest, **kw)  # noqa: E731
    with tenant_a.conn() as c:
        service.import_events(c, tenant_a.id, None, [
            obs(60, "recipient-unknown"), obs(61, "broker-known"), obs(62, "never-registered"),
            {**obs(63, "recipient-unknown"), "agent_ref": "unknown-workload"}])
        r = by_id(rules.evaluate(c, 1, now=later(2)))["AI-01"]
    assert [(f["dedup_key"], f["confidence"]) for f in r["findings"]] == [("AI-01:dispatch-assistant:recipient-unknown", "medium")]
    assert "does not show what, if anything, was transferred" in r["findings"][0]["text"]
    texts = " ".join(i["text"] for i in r["insufficient"])
    assert "never-registered is not on record" in texts and "not in the AI inventory" in texts
    assert not any("broker-known" in f["text"] for f in r["findings"])                              # an approved destination is no finding


AI01 = "SELECT id, severity, rule_version, evidence, reasons, provenance FROM alerts WHERE rule_id = 'ai-01-destination-outside-policy'"


@pytest.mark.security
def test_ai01_raises_one_alert_at_intake_for_what_the_evaluation_calls_a_finding_and_nothing_for_what_is_undecided(tenant_a, tenant_b):
    seed(tenant_a)
    seed(tenant_b)
    at = later(1)
    obs = lambda n, dest, **kw: demo._event(n, "tool.result_observed", at, request_id=f"obs-{n}", destination_ref=dest, **kw)  # noqa: E731
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM alerts WHERE rule_id LIKE 'ai-01%'") == 0            # the seed's own report is undecided
        audits = scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'alert.created'")
        service.import_events(c, tenant_a.id, None, [
            obs(60, "recipient-unknown"), obs(61, "broker-known"), obs(62, "never-registered"),
            {**obs(63, "recipient-unknown"), "agent_ref": "unknown-workload"}, obs(64, "recipient-unknown")])
        got = rows(c, AI01)
        # One alert for the agent, the destination and the day; the approved, the unregistered and the unknown workload raise none.
        assert len(got) == 1 and got[0]["severity"] == "medium" and got[0]["rule_version"] == "3"
        ev = got[0]["evidence"]
        assert [e["event_id"] for e in ev["events"]] == ["evt-0060", "evt-0064"] and ev["events_reported"] == 2
        assert ev["agent_ref"] == "dispatch-assistant" and ev["destination_ref"] == "recipient-unknown" and ev["decision_ids"] == []
        assert ev["status_at_the_time"] and "approved" not in ev["status_at_the_time"]
        assert "relayed as reported" in ev["what_happened"] and "That anything was transferred" in ev["not_shown_by_this_alert"]
        assert "Judged once" in got[0]["reasons"][1] and got[0]["provenance"] == {"rule": "ai-01-destination-outside-policy@3", "source": "ai_event",
                                                                                 "inferred": False}
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'alert.created'") == audits + 1
        # The alert and the read-only evaluation agree on what is a finding.
        r = by_id(rules.evaluate(c, 1, now=later(2)))["AI-01"]
        assert {f["dedup_key"] for f in r["findings"]} == {"AI-01:dispatch-assistant:recipient-unknown"}
        # A second import the same day adds to the alert; a replay of a stored event adds nothing.
        service.import_events(c, tenant_a.id, None, [obs(65, "recipient-unknown"), obs(60, "recipient-unknown")])
        again = rows(c, AI01)
        assert len(again) == 1 and again[0]["evidence"]["events_reported"] == 3
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'alert.created'") == audits + 1
        # Approving the destination afterwards does not close or change the alert: an event is judged once.
        execute(c, """INSERT INTO ai_destination_revisions (tenant_id, destination_id, external_id, status, max_classification)
                      SELECT tenant_id, id, external_id, 'approved', max_classification FROM ai_destinations WHERE external_id = 'recipient-unknown'""")
        assert rows(c, AI01)[0]["evidence"]["events_reported"] == 3
    with tenant_b.conn() as c:
        assert scalar(c, "SELECT count(*) FROM alerts WHERE rule_id LIKE 'ai-01%'") == 0
    # Its related records start from the runs of the events it names.
    rel = tenant_a.get(f"/ai/alerts/{again[0]['id']}/related", role="viewer").json()
    assert rel["runs"] == ["run-42"] and {"evt-0060", "evt-0064", "evt-0065"} <= {r["ref"] for r in rel["related"]}
    listed = tenant_a.get("/alerts", params={"limit": 100}).json()["items"]
    assert [a["rule_id"] for a in listed if a["rule_id"].startswith("ai-01")] == ["ai-01-destination-outside-policy"]


def test_the_alert_writer_and_the_evaluation_share_one_judgement():
    old, new = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC)
    h = [{"status": "pending", "effective_from": old}, {"status": "approved", "effective_from": new}]
    assert observed.judge(False, True, h, new) == ("insufficient", "workload_not_on_record")
    assert observed.judge(True, False, h, new) == ("insufficient", "destination_not_on_record")
    assert observed.judge(True, True, h, old - timedelta(seconds=1)) == ("insufficient", "destination_recorded_after_event")
    assert observed.judge(True, True, h, old) == ("candidate", "pending") and observed.judge(True, True, h, new) == ("in_policy", "approved")
    assert set(rules._AI01_UNSURE) == {"workload_not_on_record", "destination_not_on_record", "destination_recorded_after_event"}


def test_a_result_without_a_decision_waits_for_the_ingestion_allowance_and_observe_mode_is_undecided(tenant_a, tenant_b):
    seed(tenant_a)
    seed(tenant_b, gateway="OBSERVE")                                                              # events only, no decisions
    with tenant_b.conn() as c:
        r = by_id(rules.evaluate(c, 24))["AI-10"]
        assert r["findings"] == [] and r["state"] == "insufficient_evidence" and "OBSERVE" in r["insufficient"][0]["text"]
    with tenant_a.conn() as c:
        service.import_events(c, tenant_a.id, None, [demo._event(70, "tool.result_observed", later(1), request_id="req-undecided")])
        soon = by_id(rules.evaluate(c, 1, now=later(2)))["AI-10"]
        assert "AI-10:req-undecided" not in [f["dedup_key"] for f in soon["findings"]]
        assert any("ingestion allowance" in i["text"] for i in soon["insufficient"])
        late = by_id(rules.evaluate(c, 1, now=later(12)))["AI-10"]
        f = next(f for f in late["findings"] if f["dedup_key"] == "AI-10:req-undecided")
        assert "has no decision on record" in f["text"]


def test_delegation_model_budget_and_coverage_rules_each_have_a_positive_and_a_quiet_case(tenant_a):
    seed(tenant_a)
    now = datetime.now(UTC)
    with tenant_a.conn() as c:
        base = by_id(rules.evaluate(c, 1, now=later(1)))
        assert not any(f["dedup_key"].startswith(("AI-03:stale", "AI-11:depth", "AI-16:source")) for i in ("AI-03", "AI-11", "AI-16") for f in base[i]["findings"])
        assert not any(":model:" in f["dedup_key"] for f in base["AI-06"]["findings"])

        # AI-11: a third link under a root that allows two.
        grant = next(d for d in demo.inventory(now)["delegations"] if d["external_id"] == "grant-01")
        chain = [{**grant, "external_id": "root-2", "max_depth": 2}, {**grant, "external_id": "child-1", "parent": "root-2"},
                 {**grant, "external_id": "child-2", "parent": "child-1"}]
        out = service.import_inventory(c, tenant_a.id, None, AiInventoryImport.model_validate({"data_label": "synthetic", "delegations": chain}))
        assert out["rejected"] == []
        # AI-06: a collector reports another model version. AI-09: the budget is used up, then one more request.
        service.import_events(c, tenant_a.id, None, [demo._event(80, "model.invoked", later(0), model_version="other-model"),
                                                     demo._event(81, "usage.recorded", later(0), tokens=1200)])
        execute(c, "UPDATE ai_delegations SET calls_used = budget_calls WHERE external_id = 'grant-01'")
        body = {**next(b for _, b, _ in demo.proposals() if b["request_id"] == "req-1"), "request_id": "req-over"}
        assert service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(body))["reason_codes"] == ["budget_exhausted"]
        # AI-03: the agent is suspended while its delegation is still in force.
        execute(c, "UPDATE ai_agents SET status = 'suspended' WHERE external_id = 'dispatch-assistant'")

        res = rules.evaluate(c, 1, now=later(1))
        r = by_id(res)
        assert [f["dedup_key"] for f in r["AI-11"]["findings"]] == ["AI-11:depth:child-2"]
        assert any(f["dedup_key"] == "AI-06:dispatch-assistant:model:other-model" and "No change-window record" in f["text"] for f in r["AI-06"]["findings"])
        assert any("budget_exhausted" in f["text"] and f["basis"] == "denied_attempt" for f in r["AI-09"]["findings"])
        assert res["reported_tokens_in_window"] == 1200 and "no token limit exists" in res["note"]
        assert "AI-03:stale:grant-01" in [f["dedup_key"] for f in r["AI-03"]["findings"]]

        # AI-16: two hours on, the heartbeat is stale and the open run has been quiet.
        quiet = by_id(rules.evaluate(c, 24, now=later(120)))["AI-16"]
        keys = [f["dedup_key"] for f in quiet["findings"]]
        assert "AI-16:source:demo-collector" in keys and "AI-16:run:run-42" in keys
        assert all("unobserved" in f["text"] for f in quiet["findings"])


def test_a_destination_is_judged_by_the_state_it_had_when_the_event_happened(tenant_a, tenant_b):
    """Unapproved, then approved: the earlier event stays a finding after the approval, the later one is none."""
    import time
    seed(tenant_a)
    dest = lambda status: AiInventoryImport.model_validate({"data_label": "synthetic", "destinations": [     # noqa: E731
        {"external_id": "recipient-unknown", "name": "Recipient (synthetic)", "kind": "mailbox", "status": status, "max_classification": "public"}]})
    obs = lambda n: demo._event(n, "tool.result_observed", datetime.now(UTC), request_id=f"hist-{n}", destination_ref="recipient-unknown")  # noqa: E731
    time.sleep(0.05)
    with tenant_a.conn() as c:
        service.import_events(c, tenant_a.id, None, [obs(90)])
    time.sleep(0.05)
    with tenant_a.conn() as c:
        service.import_inventory(c, tenant_a.id, tenant_a.users["analyst"], dest("approved"))
        service.import_inventory(c, tenant_a.id, tenant_a.users["analyst"], dest("approved"))       # unchanged: no new revision
    time.sleep(0.05)
    with tenant_a.conn() as c:
        service.import_events(c, tenant_a.id, None, [obs(91)])
        r = by_id(rules.evaluate(c, 1, now=later(1)))["AI-01"]
    events = [f["refs"]["event"] for f in r["findings"]]
    assert events == ["evt-0090"] and r["findings"][0]["count"] == 1 and "unapproved at the time" in r["findings"][0]["text"]
    hist = tenant_a.get("/ai/destinations/recipient-unknown/history", role="viewer").json()
    assert [h["status"] for h in hist["revisions"]] == ["unapproved", "approved"] and hist["revisions"][1]["changed_by"] == tenant_a.users["analyst"]
    assert tenant_b.get("/ai/destinations/recipient-unknown/history").status_code == 404
    with tenant_a.conn() as c, pytest.raises(Exception, match="permission denied"):
        execute(c, "UPDATE ai_destination_revisions SET status = 'approved'")                         # history is append-only


def test_related_records_keep_exact_and_inferred_joins_apart_and_add_nothing_to_a_case(tenant_a, tenant_b):
    seed(tenant_a)
    with tenant_a.conn() as c:
        # A denial by the same agent in another run, minutes later: a lead, not a link.
        body = {**next(b for _, b, _ in demo.proposals() if b["request_id"] == "req-4"), "request_id": "req-elsewhere", "run_id": "run-99"}
        service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(body))
        # Another agent that reports the same run id: a run id is the runtime's word, so this is not the same run.
        service.evaluate(c, tenant_a.id, None, "LOCAL_ENFORCE", ProposalIn.model_validate(
            {**body, "request_id": "req-other-agent", "run_id": "run-42", "agent_ref": "some-other-agent"}))
        # And an event that names that other agent under the same run id.
        service.import_events(c, tenant_a.id, None, [
            {**demo._event(90, "model.invoked", datetime.now(UTC)), "event_id": "evt-other-agent", "agent_ref": "some-other-agent"}])
        alert = scalar(c, "SELECT id FROM alerts WHERE rule_id = 'ai-04-restricted-data-unapproved-destination'")
        before = scalar(c, "SELECT count(*) FROM incident_alerts")
    out = tenant_a.get(f"/ai/alerts/{alert}/related", role="viewer").json()
    rel = out["related"]
    assert out["requests"] == ["req-7"] and out["runs"] == ["run-42"] and out["alert"]["incident_id"] is None
    assert [r["join"] for r in rel if r["kind"] == "decision" and r["join"] == "named_by_the_alert"] == ["named_by_the_alert"]
    same_request = [r["text"] for r in rel if r["join"] == "same_request"]
    assert len(same_request) == 2 and any("tool.result_observed" in t for t in same_request)          # the request and the sensor's report
    assert all(r["strength"] == "exact" for r in rel if r["join"] in ("named_by_the_alert", "same_request", "same_run"))
    assert "req-other-agent" not in {r.get("request_id") for r in rel} and "evt-other-agent" not in {r["ref"] for r in rel}
    inferred = [r for r in rel if r["strength"] == "inferred"]
    assert [r["request_id"] for r in inferred] == ["req-elsewhere"] and inferred[0]["join"] == "same_agent_within_an_hour"
    assert rel.index(inferred[0]) == len(rel) - 1                                                     # exact joins are listed first
    assert {r["request_id"] for r in out["counterevidence"]} == {"req-1", "req-2"}                    # what was allowed in the same run
    assert "observed_after_deny" in [g["code"] for g in out["gaps"]] and "a lead and not a link" in out["note"]
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM incident_alerts") == before
        other = scalar(c, "SELECT id FROM alerts WHERE rule_id NOT LIKE 'ai-%' LIMIT 1")
    assert tenant_b.get(f"/ai/alerts/{alert}/related").status_code == 404
    assert tenant_a.get("/ai/alerts/not-an-id/related").status_code == 404 and other is None
    # Nothing was cut here, and the answer says so; a list cut at its limit is named instead of read as all there is.
    assert out["complete"] is True and out["cut_short"] == []
    from packages.aigov import correlate
    monkey = (correlate.LIMIT, correlate.NAMED)
    try:
        correlate.LIMIT = 1
        with tenant_a.conn() as c:
            cut = correlate.related(c, alert)
    finally:
        correlate.LIMIT, correlate.NAMED = monkey
    assert cut["complete"] is None and cut["limit"] == 1 and len(cut["related"]) < len(rel)
    assert all(x.endswith("(first 1)") for x in cut["cut_short"]) and cut["cut_short"]


def test_what_cannot_be_compared_is_insufficient_evidence_and_a_cut_off_window_is_never_no_finding(tenant_a, monkeypatch):
    seed(tenant_a)
    with tenant_a.conn() as c:
        restricted = scalar(c, "SELECT external_id FROM ai_resources WHERE classification = 'restricted' LIMIT 1")
        doc = scalar(c, "SELECT external_id FROM ai_documents LIMIT 1")
        norun = {k: v for k, v in demo._event(90, "tool.requested", later(0), resource_ref=restricted).items() if k not in ("run_id", "trace_id")}
        unknown = {**demo._event(91, "model.invoked", later(0), model_version="m-9"), "agent_ref": "not-registered"}
        unnamed = {k: v for k, v in demo._event(92, "document.retrieved", later(0), document_ref=doc).items() if k != "agent_ref"}
        out = service.import_events(c, tenant_a.id, None, [norun, unknown, unnamed])
        assert out["accepted"] == 3, out
        got = by_id(rules.evaluate(c, 1, now=later(1)))
        assert any(i["dedup_key"].startswith("AI-05:norun:") for i in got["AI-05"]["insufficient"])
        assert any(i["dedup_key"] == "AI-06:not-registered:model:unregistered" for i in got["AI-06"]["insufficient"])
        assert any("without naming the workload" in i["text"] for i in got["AI-08"]["insufficient"])
        assert not any("None retrieved" in f["text"] for f in got["AI-08"]["findings"])
        # A window with more records than are read: no rule may say "no finding" for it.
        whole = rules.evaluate(c, 1, now=later(1))
        assert whole["complete"] is True
        monkeypatch.setattr(rules, "MAX_ROWS", 3)
        cut = rules.evaluate(c, 1, now=later(1))
        assert cut["complete"] is False and not any(r["state"] == "no_finding" for r in cut["rules"])
        assert any(r["partial"] and "Only the first 3" in r["partial"] for r in cut["rules"])
