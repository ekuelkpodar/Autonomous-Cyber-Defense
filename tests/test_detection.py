"""T05 / T06: deterministic detection with linked evidence; no confirmed false CVE match."""
from datetime import UTC, datetime, timedelta

from hypothesis import given
from hypothesis import strategies as st

from packages.core.db import rows
from packages.detection import rules as R
from packages.detection.matching import match_component, parse_version
from tests.conftest import make_event

ADV = {"affected": [{"vendor": "examplecorp", "product": "demo_web_server",
                     "version_start_including": "2.0.0", "version_end_excluding": "2.4.5"}]}


def comp(**kw):
    return {"name": "Demo Web Server", "vendor": "examplecorp", "product": "demo_web_server",
            "component_version": "2.3.1", **kw}


def test_t06_version_aware_matching():
    assert match_component(comp(), ADV)["status"] == "open"
    assert match_component(comp(component_version="2.0.0"), ADV)["status"] == "open"
    assert match_component(comp(component_version="2.4.5"), ADV) is None      # fixed version
    assert match_component(comp(component_version="1.9.9"), ADV) is None      # before range
    assert match_component(comp(component_version="3.0"), ADV) is None
    assert match_component(comp(vendor="othercorp", product="other"), ADV) is None
    # Ambiguous inventory never becomes a confirmed finding.
    assert match_component(comp(component_version="2.3.1-custom"), ADV)["status"] == "candidate"
    assert match_component(comp(component_version=None), ADV)["status"] == "candidate"
    name_only = match_component(comp(vendor=None, product=None, name="demo_web_server"), ADV)
    assert name_only == {"status": "candidate", "match_basis": "product_name_only", "confidence": 0.2}
    assert match_component(comp(), {"affected": [{"vendor": "examplecorp", "product": "demo_web_server"}]})["status"] == "candidate"
    assert parse_version("2.3.1") == (2, 3, 1) and parse_version("2.x") is None


def test_t06_ambiguous_inventory_stays_candidate_and_raises_no_kev_alert(tenant_a):
    tenant_a.seed(events=False)
    tenant_a.post("/imports/assets", {"components": [
        {"asset": "demo-idp-01", "name": "Demo Web Server", "vendor": "examplecorp", "product": "demo_web_server", "version": "2.3-beta"},
        {"asset": "demo-workstation-01", "name": "Demo Web Server", "vendor": "examplecorp", "product": "demo_web_server", "version": "2.4.5"}]})
    tenant_a.drain()
    f = {x["asset_external_id"]: x for x in tenant_a.get("/findings").json()["items"]}
    assert set(f) == {"demo-web-01", "demo-idp-01"}                      # fixed version: no finding at all
    assert f["demo-web-01"]["status"] == "open" and f["demo-idp-01"]["status"] == "candidate"
    assert "CANDIDATE" in f["demo-idp-01"]["risk_explanation"]
    kev_alerts = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "kev-finding"]
    assert [a["asset_external_id"] for a in kev_alerts] == ["demo-web-01"]


def _fail(i, at):
    return {"id": f"e{i}", "event_class": "authentication", "outcome": "failure", "observed_at": at}


def test_auth_burst_rule_threshold_window_and_dedup_key():
    t0 = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
    ev = [_fail(i, t0 + timedelta(seconds=30 * i)) for i in range(5)]
    assert R.burst_episodes(ev[:4]) == []
    (ep,) = R.burst_episodes(ev)
    hit = R.eval_auth_burst("t", "a", ep)
    assert hit["severity"] == "medium" and hit["event_ids"] == ["e0", "e1", "e2", "e3", "e4"]
    assert hit["rule"].version == "2" and (hit["window_start"], hit["window_end"]) == (t0, t0 + timedelta(seconds=120))
    assert hit == R.eval_auth_burst("t", "a", R.burst_episodes(list(reversed(ev)))[0])   # order independent
    # Five failures spread so that no 10-minute span holds five of them: one episode, no alert.
    assert R.burst_episodes([_fail(i, t0 + timedelta(minutes=9 * i)) for i in range(5)]) == []
    # The window is half-open: events exactly 10 minutes apart are not in the same window.
    assert R.burst_episodes([_fail(i, t0) for i in range(4)] + [_fail(9, t0 + timedelta(minutes=10))]) == []
    assert len(R.burst_episodes([_fail(i, t0) for i in range(4)] + [_fail(9, t0 + timedelta(seconds=599))])) == 1
    # Successes and other classes never count; high severity needs 20 inside one window, not in total.
    noise = [{**e, "id": "s" + e["id"], "outcome": "success"} for e in ev] + [{**e, "id": "n" + e["id"], "event_class": "network"} for e in ev]
    assert R.burst_episodes(ev[:4] + noise) == []
    dense = R.burst_episodes([_fail(i, t0 + timedelta(seconds=i)) for i in range(20)])[0]
    assert R.eval_auth_burst("t", "a", dense)["severity"] == "high"
    sparse = R.burst_episodes([_fail(i, t0 + timedelta(minutes=2 * i)) for i in range(20)])[0]
    assert sparse["peak"] == 5 and len(sparse["events"]) == 20 and R.eval_auth_burst("t", "a", sparse)["severity"] == "medium"
    # Two bursts separated by 10 quiet minutes are two episodes with different keys.
    two = R.burst_episodes(ev + [_fail(10 + i, t0 + timedelta(minutes=30, seconds=i)) for i in range(5)])
    assert len(two) == 2 and len({R.eval_auth_burst("t", "a", e)["dedup_key"] for e in two}) == 2
    assert hit["dedup_key"] != R.eval_auth_burst("other-tenant", "a", ep)["dedup_key"]
    assert R.eval_auth_burst("t", "a", ep, existing_key="kept")["dedup_key"] == "kept"


@given(offset=st.integers(0, 3600), gaps=st.lists(st.integers(0, 149), min_size=4, max_size=4))
def test_burst_is_detected_wherever_it_falls_on_the_clock(offset, gaps):
    """The defect this rule version fixes: with clock-aligned windows a burst that straddled a
    10-minute boundary was split and missed. Any 5 failures inside less than 10 minutes must alert."""
    t = datetime(2026, 11, 10, 9, 0, tzinfo=UTC) + timedelta(seconds=offset)
    times = [t]
    for g in gaps:                      # four gaps of at most 149 s: the five events span under 10 minutes
        times.append(times[-1] + timedelta(seconds=g))
    episodes = R.burst_episodes([_fail(i, at) for i, at in enumerate(times)])
    assert len(episodes) == 1 and episodes[0]["peak"] == 5


def test_t05_known_sequence_produces_deterministic_alerts_with_evidence(tenant_a):
    tenant_a.seed()
    alerts = {a["rule_id"]: a for a in tenant_a.get("/alerts").json()["items"]}
    assert set(alerts) == {"auth-failure-burst", "kev-finding", "control-drift-reported"}
    burst = tenant_a.get(f"/alerts/{alerts['auth-failure-burst']['id']}").json()
    assert burst["severity"] == "medium" and burst["asset_id"] == tenant_a.asset_id("demo-workstation-01")
    assert len(burst["events"]) == 6 and all(e["outcome"] == "failure" and e["evidence_ref"].startswith("fixture://auth/") for e in burst["events"])
    assert burst["reasons"][0] == "6 failure events within 10 minutes >= threshold 5" and burst["priority_detail"]["missing_inputs"]
    kev = alerts["kev-finding"]
    assert kev["kev_escalation"] is True and kev["finding_id"] and kev["evidence"]["namespace"] == "synthetic"
    drift = tenant_a.get(f"/alerts/{alerts['control-drift-reported']['id']}").json()
    assert drift["evidence"]["control_id"] == "DEMO-CTRL-MFA-ADMIN" and len(drift["events"]) == 1
    # Highest priority first is derivable; every alert carries rule version and reasons.
    assert {a["rule_id"]: a["rule_version"] for a in alerts.values()} == {
        "auth-failure-burst": "2", "kev-finding": "1", "control-drift-reported": "1"}
    assert all(a["reasons"] for a in alerts.values())


def test_below_threshold_then_late_arrival_updates_single_alert(tenant_a):
    tenant_a.seed(events=False)
    tenant_a.post("/imports/events", {"events": [make_event(i, second=i) for i in range(4)]})
    tenant_a.drain()
    assert [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst"] == []
    # Two late events (earlier event time, later ingestion) complete the window: not dropped.
    tenant_a.post("/imports/events", {"events": [make_event(10, second=40), make_event(11, minute=3)]})
    tenant_a.drain()
    a = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst"]
    assert len(a) == 1 and a[0]["event_count"] == 6
    tenant_a.post("/imports/events", {"events": [make_event(12, minute=9)]})
    tenant_a.drain()
    a2 = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst"]
    assert len(a2) == 1 and a2[0]["id"] == a[0]["id"] and a2[0]["event_count"] == 7 and a2[0]["version"] > a[0]["version"]
    # Successful logins and other assets never count.
    tenant_a.post("/imports/events", {"events": [make_event(20 + i, outcome="success", minute=20, second=i) for i in range(9)]})
    tenant_a.drain()
    assert len([a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst"]) == 1


def _bursts(tenant):
    return [a for a in tenant.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst"]


def test_burst_across_a_clock_boundary_alerts_once_and_survives_late_arrivals(tenant_a):
    tenant_a.seed(events=False)
    # 3 failures at 09:08-09:09 and 3 at 09:10-09:11: three on each side of the 09:10 boundary.
    first = [make_event(i, minute=8, second=20 * i) for i in range(3)] + [make_event(3 + i, minute=10, second=20 * i) for i in range(3)]
    tenant_a.post("/imports/events", {"events": first})
    tenant_a.drain()
    (a,) = _bursts(tenant_a)
    assert a["event_count"] == 6 and a["evidence"]["peak_count"] == 6 and a["rule_version"] == "2"
    assert a["window_start"].startswith("2026-11-10T09:08:00") and a["window_end"].startswith("2026-11-10T09:10:40")
    # Replaying the same events changes nothing.
    tenant_a.post("/imports/events", {"events": first})
    tenant_a.drain()
    assert [(x["id"], x["version"]) for x in _bursts(tenant_a)] == [(a["id"], a["version"])]
    # A late event EARLIER than the episode's first event moves its start: still the same alert.
    tenant_a.post("/imports/events", {"events": [make_event(50, minute=5)]})
    tenant_a.drain()
    (b,) = _bursts(tenant_a)
    assert b["id"] == a["id"] and b["event_count"] == 7 and b["window_start"].startswith("2026-11-10T09:05:00") and b["version"] > a["version"]
    # A separate burst 20 minutes later is its own alert ...
    tenant_a.post("/imports/events", {"events": [make_event(60 + i, minute=30, second=i) for i in range(5)]})
    tenant_a.drain()
    two = _bursts(tenant_a)
    assert len(two) == 2 and {x["status"] for x in two} == {"open"}
    # ... until late events fill the gap and join them: the older alert continues, the other is closed as merged.
    tenant_a.post("/imports/events", {"events": [make_event(70 + i, minute=15 + 5 * i) for i in range(3)]})
    tenant_a.drain()
    merged = {x["id"]: x for x in _bursts(tenant_a)}
    assert merged[a["id"]]["status"] == "open" and merged[a["id"]]["event_count"] == 15
    other = next(x for x in merged.values() if x["id"] != a["id"])
    assert other["status"] == "closed" and a["id"] in other["disposition_note"]
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM audit_log WHERE action = 'alert.merged'")) == 1
        assert len(rows(c, "SELECT 1 FROM alert_events WHERE alert_id = :a", a=a["id"])) == 15


def test_triage_disposition_suppression_and_optimistic_concurrency(tenant_a):
    tenant_a.seed()
    a = next(a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "auth-failure-burst")
    r = tenant_a.patch(f"/alerts/{a['id']}", {"status": "closed", "disposition": "false_positive",
                                                "suppress_minutes": 60, "expected_version": a["version"]})
    assert r.status_code == 200 and r.json()["disposition"] == "false_positive"
    assert tenant_a.patch(f"/alerts/{a['id']}", {"status": "open", "expected_version": a["version"]}).status_code == 409
    # A new burst in another window is suppressed (recorded in audit, not silently dropped).
    tenant_a.post("/imports/events", {"events": [make_event(100 + i, minute=30, second=i) for i in range(6)]})
    tenant_a.drain()
    assert len([x for x in tenant_a.get("/alerts").json()["items"] if x["rule_id"] == "auth-failure-burst"]) == 1
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM audit_log WHERE action = 'alert.suppressed'")) == 1
