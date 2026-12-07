"""Analyst dispositions as labelled data, and what they say about rule thresholds."""
import pytest
from hypothesis import given
from hypothesis import strategies as st
from sqlalchemy.exc import DBAPIError

from packages.core.db import execute, rows
from packages.detection.evaluation import MIN_LABELS, summarize, threshold_sweep, wilson
from tests.conftest import make_event


@given(st.integers(0, 400), st.integers(0, 400))
def test_wilson_interval_is_a_valid_interval_around_the_share(k, extra):
    n = k + extra
    if n == 0:
        assert wilson(0, 0) is None
        return
    lo, hi = wilson(k, n)
    assert 0 <= lo <= round(k / n, 4) <= hi <= 1
    if n >= 2:
        wider = wilson(k // 2, n // 2) if n // 2 else None
        assert wider is None or (wider[1] - wider[0]) >= (hi - lo) - 0.02     # fewer labels, no narrower


def test_summary_and_sweep_are_honest_about_small_samples():
    assert summarize([]) == {"labelled": 0, "true_positive": 0, "false_positive": 0, "benign": 0,
                             "true_positive_share": None, "true_positive_share_interval_95": None, "sufficient": False}
    s = summarize(["true_positive"] * 3 + ["false_positive", "benign"])
    assert s["true_positive_share"] == 0.6 and s["sufficient"] is False
    assert s["true_positive_share_interval_95"][0] < 0.3 and s["true_positive_share_interval_95"][1] > 0.85
    assert summarize(["true_positive"] * MIN_LABELS)["sufficient"] is True
    labelled = [(5, "false_positive"), (6, "false_positive"), (6, "benign"), (8, "true_positive"), (25, "true_positive")]
    sweep = threshold_sweep(labelled, current=5)
    assert [r["threshold"] for r in sweep] == list(range(5, 17)) and sweep[0]["is_current"]
    by = {r["threshold"]: r for r in sweep}
    assert (by[5]["alerts_kept"], by[5]["true_positives_kept"], by[5]["true_positive_share"]) == (5, 2, 0.4)
    assert (by[7]["alerts_kept"], by[7]["not_true_positive_kept"], by[7]["true_positives_dropped"]) == (2, 0, 0)
    assert (by[9]["alerts_kept"], by[9]["true_positives_dropped"]) == (1, 1)       # raising it this far loses a real one
    assert all(r["sufficient"] is False for r in sweep) and threshold_sweep([], 5) == []


def test_dispositions_become_append_only_labels_and_feed_the_evaluation(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    # Three episodes on three assets with different peaks: 5, 7 and 9 failures.
    batches = {"demo-workstation-01": 5, "demo-web-01": 7, "demo-idp-01": 9}
    n = 0
    events = []
    for asset, count in batches.items():
        for i in range(count):
            n += 1
            events.append(make_event(n, asset=asset, minute=i % 9))
    for e in events:
        e["tenant_id"] = tenant_a.slug
    assert tenant_a.post("/imports/events", {"events": events}).status_code == 201
    tenant_a.drain()
    alerts = {a["asset_external_id"]: a for a in tenant_a.get("/alerts", params={"rule_id": "auth-failure-burst"}).json()["items"]}
    assert {k: v["evidence"]["peak_count"] for k, v in alerts.items()} == batches
    before = tenant_a.get("/detection-rules/evaluation", role="viewer").json()
    burst = next(i for i in before["items"] if i["rule_id"] == "auth-failure-burst" and i["is_current_version"])
    assert (burst["alerts"], burst["labelled"], burst["unlabelled"], burst["true_positive_share"]) == (3, 0, 3, None)
    assert burst["threshold"]["sweep"] == [] and len(before["caveats"]) == 4 and before["min_labels"] == 30
    assert {i["rule_id"] for i in before["items"]} >= {"auth-failure-burst", "kev-finding", "control-drift-reported"}

    def label(asset, disposition, note=None, role="analyst"):
        return tenant_a.patch(f"/alerts/{alerts[asset]['id']}", {"disposition": disposition, "disposition_note": note}, role=role)

    assert label("demo-workstation-01", "false_positive", role="viewer").status_code == 403
    assert label("demo-workstation-01", "false_positive", "user mistyped a new password").status_code == 200
    assert label("demo-web-01", "benign", "scheduled scanner").status_code == 200
    assert label("demo-idp-01", "true_positive").status_code == 200
    assert label("demo-idp-01", "true_positive").status_code == 200                # unchanged judgement: no new label
    assert label("demo-web-01", "true_positive", "scanner was not scheduled after all").status_code == 200
    assert tenant_a.patch(f"/alerts/{alerts['demo-idp-01']['id']}", {"status": "closed"}).status_code == 200   # no disposition: no label
    detail = tenant_a.get(f"/alerts/{alerts['demo-web-01']['id']}").json()
    assert [(x["disposition"], x["note"]) for x in detail["labels"]] == [
        ("true_positive", "scanner was not scheduled after all"), ("benign", "scheduled scanner")]
    assert detail["labels"][0]["labelled_by"] == f"analyst@{tenant_a.slug}.example"
    assert detail["labels"][0]["features"] == {"peak_count": 7, "event_count": 7, "severity": "medium", "kev_escalation": False}
    ev = tenant_a.get("/detection-rules/evaluation").json()
    burst = next(i for i in ev["items"] if i["rule_id"] == "auth-failure-burst" and i["is_current_version"])
    # The latest label of each alert counts once; the superseded 'benign' stays on record but is not counted.
    assert (burst["labelled"], burst["true_positive"], burst["false_positive"], burst["benign"], burst["unlabelled"]) == (3, 2, 1, 0, 0)
    assert burst["true_positive_share"] == 0.6667 and burst["sufficient"] is False
    lo, hi = burst["true_positive_share_interval_95"]
    assert lo < 0.25 and hi > 0.9                                                  # three labels say very little
    sweep = {r["threshold"]: r for r in burst["threshold"]["sweep"]}
    assert burst["threshold"]["current"] == 5 and burst["threshold"]["labels_with_measurement"] == 3
    assert (sweep[5]["alerts_kept"], sweep[5]["true_positives_kept"]) == (3, 2)
    assert (sweep[6]["alerts_kept"], sweep[6]["true_positive_share"], sweep[6]["true_positives_dropped"]) == (2, 1.0, 0)
    assert (sweep[8]["alerts_kept"], sweep[8]["true_positives_dropped"]) == (1, 1)
    assert "does not change the rule" in burst["threshold"]["note"]
    # Labels are append-only for the application role, and invisible to another tenant.
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM alert_labels")) == 4
    for sql in ("UPDATE alert_labels SET disposition = 'benign'", "DELETE FROM alert_labels"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            execute(c, sql)
    other = tenant_b.get("/detection-rules/evaluation").json()
    assert all(i["labelled"] == 0 for i in other["items"]) and not any(i["rule_id"] == "auth-failure-burst" and i["alerts"] for i in other["items"])
    with tenant_b.conn() as c:
        assert rows(c, "SELECT 1 FROM alert_labels") == []
