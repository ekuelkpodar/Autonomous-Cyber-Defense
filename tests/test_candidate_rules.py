"""The candidate destination rule (owner decision D-10): a replay over stored sensor records that writes nothing."""
import json
from pathlib import Path

from packages.core.db import scalar

ENGINE = Path(__file__).parent.parent / "packages/detection/engine.py"
MAP = {"10.20.0.11": "demo-web-01", "10.20.0.12": "demo-workstation-01"}


def _eve(i, src, dst, port=443, hour=9, day=10):
    return json.dumps({"timestamp": f"2026-11-{day:02d}T{hour:02d}:00:{i:02d}.000000+0000", "flow_id": 5000 + i, "event_type": "alert",
                       "src_ip": src, "src_port": 40000 + i, "dest_ip": dst, "dest_port": port, "proto": "TCP",
                       "alert": {"action": "allowed", "gid": 1, "signature_id": 9100000 + i, "rev": 1,
                                 "signature": f"SYNTHETIC test signature {i}", "category": "Synthetic Category", "severity": 3}})


LINES = [
    _eve(1, "10.20.0.11", "203.0.113.9"), _eve(2, "10.20.0.11", "203.0.113.9", hour=11),      # same asset, destination and day: one alert
    _eve(3, "10.20.0.11", "203.0.113.9", day=11),                                             # another day: another alert
    _eve(4, "10.20.0.12", "198.51.100.50", port=8443),                                        # on the list
    _eve(5, "10.20.0.12", "10.20.0.11"),                                                      # inside to inside
    _eve(6, "198.51.100.7", "10.20.0.11"),                                                    # from outside
    _eve(7, "10.20.0.12", "2001:db8::5"),                                                     # another address family, not listed
    _eve(8, "10.20.0.12", "224.0.0.251", port=5353),                                          # multicast: not a destination outside
]
NOTICE = json.dumps({"ts": "2026-11-10T09:10:23.000000Z", "note": "Synthetic::Fixture_Notice", "msg": "SYNTHETIC notice, one address",
                     "src": "10.20.0.12"})
BODY = {"internal": ["10.20.0.0/16"], "allowed": ["198.51.100.0/24"]}


def test_the_candidate_is_replayed_on_stored_records_accounts_for_each_and_writes_nothing(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    for fmt, content in (("suricata-eve", "\n".join(LINES)), ("zeek-notice", NOTICE)):
        r = tenant_a.post("/imports/telemetry", {"format": fmt, "content": content, "asset_map": MAP, "classification": "synthetic"})
        assert r.status_code == 201, r.text
    tenant_a.drain()
    listed = tenant_a.get("/detection-candidates", role="viewer").json()
    assert [c["id"] for c in listed["items"]] == ["unlisted-destination"] and listed["items"][0]["mode"] == "replay_only"
    assert "unlisted-destination" not in {r["id"] for r in tenant_a.get("/detection-rules").json()["items"]}   # not a rule
    assert tenant_a.post("/detection-candidates/unlisted-destination/replay", BODY, role="viewer").status_code == 403
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("alerts", "alert_events", "alert_labels", "outbox", "events")}
    r = tenant_a.post("/detection-candidates/unlisted-destination/replay", BODY)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["changes_rule"] is False and out["writes_alerts"] is False and out["shipped"] is None
    # Every record read is in exactly one group, and one that cannot be decided is not counted as clean.
    assert out["events_replayed"] == 9 == sum(out["records"].values())
    assert out["records"] == {"candidate": 4, "no_usable_addresses": 1, "source_not_internal": 1, "destination_internal": 1,
                              "destination_listed": 1, "destination_not_routable": 1}
    assert out["candidate"] == {"alerts": 3, "assets": 2, "destinations": 2}
    top = out["samples"][0]
    assert (top["destination"], top["day"], top["records"], top["destination_ports"]) == ("203.0.113.9", "2026-11-10", 2, [443])
    assert {(s["destination"], s["day"]) for s in out["samples"]} == {("203.0.113.9", "2026-11-10"), ("203.0.113.9", "2026-11-11"),
                                                                     ("2001:db8::5", "2026-11-10")}
    assert out["judgements"]["sufficient"] is False and any("not connection logs" in c for c in out["caveats"])
    assert any("does not say that a connection succeeded" in c for c in out["caveats"])
    with tenant_a.conn() as c:
        assert before == {t: scalar(c, f"SELECT count(*) FROM {t}") for t in before}
        # The audit entry says a replay ran; it does not hold the ranges or the list.
        entry = c.exec_driver_sql("SELECT reason FROM audit_log WHERE action = 'rule.candidate_replayed'").scalar_one()
        assert entry == "read-only replay of stored events"
    # A wider list leaves fewer; an interval narrows what is read.
    wide = tenant_a.post("/detection-candidates/unlisted-destination/replay", {**BODY, "allowed": ["198.51.100.0/24", "203.0.113.9", "2001:db8::/32"]})
    assert wide.json()["candidate"]["alerts"] == 0 and wide.json()["records"]["destination_listed"] == 5
    day = tenant_a.post("/detection-candidates/unlisted-destination/replay", {**BODY, "since": "2026-11-11T00:00:00Z"}).json()
    assert day["events_replayed"] == 1 and day["candidate"]["alerts"] == 1
    # Input that cannot be used is refused, and another tenant's records are not read.
    for bad in ({"internal": []}, {"internal": ["not-a-network"]}, {"internal": ["10.0.0.0/8"], "allowed": ["x/99"]},
                {**BODY, "since": "2026-11-12T00:00:00Z", "until": "2026-11-11T00:00:00Z"}, {**BODY, "threshold": 3}):
        assert tenant_a.post("/detection-candidates/unlisted-destination/replay", bad).status_code == 422, bad
    other = tenant_b.post("/detection-candidates/unlisted-destination/replay", BODY).json()
    assert other["events_replayed"] == 0 and other["candidate"]["alerts"] == 0 and other["interval"]["first_event"] is None


def test_detection_does_not_run_the_candidate():
    """The engine must not import the candidate module: a candidate raises nothing until an owner decision and a code change."""
    source = ENGINE.read_text()
    assert "detection.candidates" not in source and "import candidates" not in source and "unlisted" not in source
    from packages.detection import candidates, rules
    assert candidates.UNLISTED_DESTINATION["id"] not in {r.id for r in rules.RULES}


def test_an_ipv4_address_written_inside_ipv6_is_that_address_and_non_routable_destinations_are_their_own_group():
    from packages.detection import candidates as C
    assert str(C._address("::ffff:10.0.0.5")) == "10.0.0.5" and C._in(C._address("::ffff:10.0.0.5"), C._networks(["10.0.0.0/8"], "internal", True))
    assert C._address("not an address") is None and str(C._address("2001:db8::5")) == "2001:db8::5"
    for a in ("224.0.0.251", "ff02::1", "255.255.255.255", "127.0.0.1", "169.254.1.1", "fe80::1", "0.0.0.0", "::"):
        assert C._not_routable(C._address(a)), a
    for a in ("203.0.113.9", "8.8.8.8", "10.0.0.5", "2001:db8::5"):
        assert not C._not_routable(C._address(a)), a
