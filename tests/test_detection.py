"""T05 / T06: deterministic detection with linked evidence; no confirmed false CVE match."""
from datetime import UTC, datetime, timedelta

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


def test_auth_burst_rule_threshold_window_and_dedup_key():
    win = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
    ev = [{"id": f"e{i}", "event_class": "authentication", "outcome": "failure",
           "observed_at": win + timedelta(seconds=30 * i)} for i in range(5)]
    assert R.eval_auth_burst("t", "a", win, ev[:4]) is None
    hit = R.eval_auth_burst("t", "a", win, ev)
    assert hit["severity"] == "medium" and hit["event_ids"] == ["e0", "e1", "e2", "e3", "e4"]
    assert hit == R.eval_auth_burst("t", "a", win, list(reversed(ev)))    # order independent
    outside = [{**e, "observed_at": win + timedelta(minutes=11)} for e in ev]
    assert R.eval_auth_burst("t", "a", win, outside) is None
    assert R.eval_auth_burst("t", "a", win, ev * 4)["severity"] == "high"
    assert hit["dedup_key"] != R.eval_auth_burst("other-tenant", "a", win, ev)["dedup_key"]
    assert R.window_start(win + timedelta(minutes=9, seconds=59), 600) == win


def test_t05_known_sequence_produces_deterministic_alerts_with_evidence(tenant_a):
    tenant_a.seed()
    alerts = {a["rule_id"]: a for a in tenant_a.get("/alerts").json()["items"]}
    assert set(alerts) == {"auth-failure-burst", "kev-finding", "control-drift-reported"}
    burst = tenant_a.get(f"/alerts/{alerts['auth-failure-burst']['id']}").json()
    assert burst["severity"] == "medium" and burst["asset_id"] == tenant_a.asset_id("demo-workstation-01")
    assert len(burst["events"]) == 6 and all(e["outcome"] == "failure" and e["evidence_ref"].startswith("fixture://auth/") for e in burst["events"])
    assert burst["reasons"][0] == "6 failure events >= threshold 5" and burst["priority_detail"]["missing_inputs"]
    kev = alerts["kev-finding"]
    assert kev["kev_escalation"] is True and kev["finding_id"] and kev["evidence"]["namespace"] == "synthetic"
    drift = tenant_a.get(f"/alerts/{alerts['control-drift-reported']['id']}").json()
    assert drift["evidence"]["control_id"] == "DEMO-CTRL-MFA-ADMIN" and len(drift["events"]) == 1
    # Highest priority first is derivable; every alert carries rule version and reasons.
    assert all(a["rule_version"] == "1" and a["reasons"] for a in alerts.values())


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
