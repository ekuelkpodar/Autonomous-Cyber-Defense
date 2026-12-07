"""Replaying stored events against a candidate rule configuration: read-only, like for like."""
from packages.core.db import rows, scalar
from packages.detection import rules as R
from packages.detection.replay import ReplayTooLarge, replay_auth_burst
from tests.conftest import make_event


def _events(slug):
    """Four assets: 3 failures (below today's threshold), 5, 7 and 22 failures, plus one success."""
    spec = {"demo-db-01": 3, "demo-workstation-01": 5, "demo-web-01": 7, "demo-idp-01": 22}
    out, n = [], 0
    for asset, count in spec.items():
        for i in range(count):
            n += 1
            out.append(make_event(n, asset=asset, minute=i % 9, second=i))
    out.append(make_event(n + 1, asset="demo-db-01", outcome="success"))
    for e in out:
        e["tenant_id"] = slug
    return out


def test_candidate_defaults_reproduce_the_shipped_rule():
    base = {"event_class": "authentication", "outcome": "failure"}
    from datetime import UTC, datetime, timedelta
    t0 = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
    evs = [{**base, "id": i, "observed_at": t0 + timedelta(minutes=4 * i)} for i in range(6)]
    assert R.burst_episodes(evs) == R.burst_episodes(evs, R.AUTH_BURST_THRESHOLD, R.AUTH_BURST.window_seconds) == []
    assert [e["peak"] for e in R.burst_episodes(evs, threshold=3)] == [3]          # 3 within any 10 minutes
    assert [e["peak"] for e in R.burst_episodes(evs, window_seconds=1800)] == [6]  # a wider window sees them together
    assert R.burst_episodes(evs, threshold=3, window_seconds=120) == []


def test_replay_compares_like_for_like_and_changes_nothing(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    tenant_b.seed(events=False)
    assert tenant_a.post("/imports/assets", {"assets": [{"external_id": "demo-db-01", "name": "db", "asset_type": "server"}]}).status_code == 201
    assert tenant_a.post("/imports/events", {"events": _events(tenant_a.slug)}).status_code == 201
    tenant_a.drain()
    alerts = {a["asset_external_id"]: a for a in tenant_a.get("/alerts", params={"rule_id": "auth-failure-burst"}).json()["items"]}
    assert set(alerts) == {"demo-workstation-01", "demo-web-01", "demo-idp-01"}
    for asset, disposition in (("demo-workstation-01", "false_positive"), ("demo-idp-01", "true_positive")):
        assert tenant_a.patch(f"/alerts/{alerts[asset]['id']}", {"disposition": disposition}).status_code == 200

    def state():
        with tenant_a.conn() as c:
            return (rows(c, "SELECT id, version, severity, evidence, rule_version FROM alerts ORDER BY id"),
                    scalar(c, "SELECT count(*) FROM alert_labels"), scalar(c, "SELECT count(*) FROM outbox"))

    before = state()
    replay = lambda body, role="analyst", t=tenant_a: t.post("/detection-rules/auth-failure-burst/replay", body, role=role)  # noqa: E731
    # The shipped settings reproduce the shipped rule exactly.
    same = replay({"threshold": 5}).json()
    assert same["changes_rule"] is False and same["events_replayed"] == 37 and same["assets_with_events"] == 4
    assert same["current"] == {"rule_version": "2", "threshold": 5, "window_seconds": 600, "high_threshold": 20,
                               "alerts": 3, "by_severity": {"medium": 2, "high": 1}}
    assert same["candidate"] == {**same["current"], "rule_version": None}
    assert same["difference"] == {"current_alerts_kept": 3, "current_alerts_dropped": 0, "new_alerts": 0}
    assert same["judgements"]["kept"] == {"true_positive": 1, "false_positive": 1, "benign": 0, "unjudged": 1}
    assert same["judgements"]["sufficient"] is False and same["judgements"]["kept_true_positive_share"] == 0.5
    # Raising the threshold drops the two smaller alerts; the judged false positive goes, the true positive stays.
    up = replay({"threshold": 8}).json()
    assert up["candidate"]["alerts"] == 1 and up["difference"] == {"current_alerts_kept": 1, "current_alerts_dropped": 2, "new_alerts": 0}
    assert up["judgements"]["dropped"] == {"true_positive": 0, "false_positive": 1, "benign": 0, "unjudged": 1}
    assert up["judgements"]["kept"]["true_positive"] == 1 and up["judgements"]["kept_true_positive_share"] == 1.0
    assert [s["peak"] for s in up["samples"]["dropped"]] == [7, 5] and up["samples"]["dropped"][1]["judgement"] == "false_positive"
    # Lowering it shows what would be added, which the label table cannot: those alerts were never judged.
    down = replay({"threshold": 3}).json()
    assert down["candidate"]["alerts"] == 4 and down["difference"]["new_alerts"] == 1
    assert down["judgements"]["new"] == {"unjudged": 1} and down["samples"]["new"][0]["peak"] == 3
    assert down["samples"]["new"][0]["asset_id"] == tenant_a.asset_id("demo-db-01") and down["samples"]["new"][0]["judgement"] is None
    # A narrower window and a higher severity line are replayed the same way.
    narrow = replay({"threshold": 5, "window_seconds": 60, "high_threshold": 6}).json()
    assert narrow["candidate"]["window_seconds"] == 60 and narrow["candidate"]["alerts"] < 3
    # The interval limits which stored events are read.
    part = replay({"threshold": 5, "since": "2026-11-10T09:05:00Z", "until": "2026-11-10T09:08:00Z"}).json()
    assert 0 < part["events_replayed"] < 37 and part["interval"]["since"].startswith("2026-11-10T09:05")
    assert len(same["caveats"]) == 6 and "Nothing was changed" in same["caveats"][0]
    # Nothing moved: same alerts, same versions, same labels, nothing queued.
    assert state() == before
    assert R.AUTH_BURST_THRESHOLD == 5 and R.AUTH_BURST.version == "2"
    # It is recorded who replayed what.
    audit = tenant_a.get("/audit", role="auditor").json()["items"]
    replayed = [a for a in audit if a["action"] == "rule.replayed"]
    assert len(replayed) == 5 and replayed[0]["object_id"] == "auth-failure-burst"
    # Refusals.
    assert replay({"threshold": 5}, role="viewer").status_code == 403
    assert replay({"threshold": 5}, role="auditor").status_code == 403
    assert replay({"threshold": 1}).status_code == 422 and replay({"threshold": 5, "window_seconds": 5}).status_code == 422
    assert replay({"threshold": 5, "apply": True}).status_code == 422                      # there is no way to ask for a change
    assert replay({"threshold": 30, "high_threshold": 10}).json()["error"]["code"] == "invalid_candidate"
    assert replay({"threshold": 5, "since": "2026-11-11T00:00:00Z", "until": "2026-11-10T00:00:00Z"}).json()["error"]["code"] == "invalid_interval"
    assert replay({"threshold": 5, "since": "2026-11-10T09:00:00"}).status_code == 422       # a time without a zone is ambiguous
    assert tenant_a.post("/detection-rules/kev-finding/replay", {"threshold": 5}).json()["error"]["code"] == "not_replayable"
    assert tenant_a.post("/detection-rules/nope/replay", {"threshold": 5}).status_code == 404
    # Another tenant replays only its own events: none.
    other = replay({"threshold": 2}, t=tenant_b).json()
    assert other["events_replayed"] == 0 and other["candidate"]["alerts"] == 0 and other["interval"]["first_event"] is None
    # More events than one replay may read is an error, never a silently partial answer.
    with tenant_a.conn() as c:
        try:
            replay_auth_burst(c, 5, max_events=10)
            raise AssertionError("expected ReplayTooLarge")
        except ReplayTooLarge:
            pass
        assert replay_auth_burst(c, 5, max_events=37)["events_replayed"] == 37
