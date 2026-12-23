"""The destination rule (owner decision D-10): its replay over stored sensor records, which writes nothing, and since
the owner's decision of 2026-12-22 the shipped rule, which raises alerts from the tenant's stored settings."""
import json
from pathlib import Path

from packages.core.db import scalar
from packages.core.hashing import sha256_json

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
    assert listed["items"][0]["status"] == "shipped_as_rule" and listed["items"][0]["shipped_as"] == "unlisted-destination@2"
    shipped = {r["id"]: r for r in tenant_a.get("/detection-rules").json()["items"]}["unlisted-destination"]
    assert shipped["techniques"] == [] and "Deliberately not mapped" in shipped["technique_note"]
    assert "not a connection log" in shipped["description"]
    # This tenant has set no internal range: the rule is not configured and raised nothing on the import above.
    state = tenant_a.get("/detection-rules/unlisted-destination/settings", role="viewer").json()
    assert state["state"] == "not_configured" and "not a clean result" in state["state_note"] and state["version"] == 0
    assert not [a for a in tenant_a.get("/alerts", params={"limit": 200}).json()["items"] if a["rule_id"] == "unlisted-destination"]
    assert tenant_a.post("/detection-candidates/unlisted-destination/replay", BODY, role="viewer").status_code == 403
    with tenant_a.conn() as c:
        before = {t: scalar(c, f"SELECT count(*) FROM {t}") for t in ("alerts", "alert_events", "alert_labels", "outbox", "events")}
    r = tenant_a.post("/detection-candidates/unlisted-destination/replay", BODY)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["changes_rule"] is False and out["writes_alerts"] is False and out["shipped"] == "unlisted-destination@2"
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


def test_detection_runs_the_rule_and_never_the_replay_module():
    """The engine runs the shipped rule. It must not import the replay module, whose ranges come from a request."""
    source = ENGINE.read_text()
    assert "detection.candidates" not in source and "import candidates" not in source and "candidates." not in source
    from packages.detection import candidates, rules
    assert rules.UNLISTED_DESTINATION in rules.RULES and candidates.SHIPPED_AS == f"{rules.UNLISTED_DESTINATION.id}@{rules.UNLISTED_DESTINATION.version}"
    # No other candidate became a rule with it.
    assert [c["id"] for c in candidates.CANDIDATES] == ["unlisted-destination"]


SETTINGS = {"internal_ranges": ["10.20.0.0/16"], "allowed_destinations": ["198.51.100.0/24"], "expected_version": 0}
URL = "/detection-rules/unlisted-destination/settings"


def _mine(t):
    return sorted((a for a in t.get("/alerts", params={"limit": 200}).json()["items"] if a["rule_id"] == "unlisted-destination"),
                  key=lambda a: (a["window_start"], a["title"]))


def test_the_shipped_rule_raises_one_alert_per_asset_destination_and_day_from_the_tenants_stored_settings(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    # Only a tenant administrator sets the ranges; what cannot be used is refused; a stale version is a conflict.
    assert tenant_a.put(URL, SETTINGS, role="analyst").status_code == 403
    for bad in ({**SETTINGS, "internal_ranges": ["not-a-network"]}, {**SETTINGS, "allowed_destinations": ["x/99"]},
                {**SETTINGS, "internal_ranges": [f"10.{i}.0.0/16" for i in range(51)]}, {"internal_ranges": ["10.0.0.0/8"]}):
        assert tenant_a.put(URL, bad, role="tenant_admin").status_code == 422, bad
    r = tenant_a.put(URL, SETTINGS, role="tenant_admin")
    assert r.status_code == 200, r.text
    stored = r.json()
    assert stored["state"] == "configured" and stored["version"] == 1 and stored["internal_ranges"] == ["10.20.0.0/16"]
    assert tenant_a.put(URL, SETTINGS, role="tenant_admin").status_code == 409
    assert tenant_b.get(URL).json()["state"] == "not_configured"                       # another tenant's settings are its own
    with tenant_a.conn() as c:
        entry = c.exec_driver_sql("SELECT reason, after_hash FROM audit_log WHERE action = 'rule.destination_settings'").one()
        assert entry[0] == "tenant settings of the rule changed: 1 internal ranges, 1 allowed destinations"
        assert entry[1] == sha256_json({"internal_ranges": ["10.20.0.0/16"], "allowed_destinations": ["198.51.100.0/24"]})

    body = {"format": "suricata-eve", "content": "\n".join(LINES), "asset_map": MAP, "classification": "synthetic"}
    assert tenant_a.post("/imports/telemetry", body).status_code == 201
    assert tenant_b.post("/imports/telemetry", body).status_code == 201                # same records, no settings
    tenant_a.drain()
    tenant_b.drain()
    alerts = _mine(tenant_a)
    # Records 1 and 2 share asset, destination and day; record 3 is another day; record 7 another destination.
    assert [(a["evidence"]["destination"], a["evidence"]["day"], a["event_count"]) for a in alerts] == [
        ("2001:db8::5", "2026-11-10", 1), ("203.0.113.9", "2026-11-10", 2), ("203.0.113.9", "2026-11-11", 1)]
    assert all(a["severity"] == "low" and a["rule_version"] == "2" for a in alerts)
    assert all(any("not a connection log" in x for x in a["reasons"]) for a in alerts)
    assert all("transferred" in " ".join(a["reasons"]) and "exfiltrat" not in json.dumps(a).lower() for a in alerts)
    assert _mine(tenant_b) == []
    # The rule and the replay judge a record the same way: the replay with the stored ranges counts the same alerts.
    replay = tenant_a.post("/detection-candidates/unlisted-destination/replay", BODY).json()
    assert replay["candidate"]["alerts"] == len(alerts) == 3
    # The same file again raises nothing new.
    assert tenant_a.post("/imports/telemetry", body).status_code == 201
    tenant_a.drain()
    assert len(_mine(tenant_a)) == 3

    # A wider list applies to records imported from now on; alerts already raised stay.
    wider = {"internal_ranges": ["10.20.0.0/16"], "allowed_destinations": ["198.51.100.0/24", "203.0.113.0/24"], "expected_version": 1}
    assert tenant_a.put(URL, wider, role="tenant_admin").json()["version"] == 2
    later = "\n".join([_eve(21, "10.20.0.11", "203.0.113.9", day=12), _eve(22, "10.20.0.11", "192.0.2.77", day=12)])
    assert tenant_a.post("/imports/telemetry", {**body, "content": later}).status_code == 201
    tenant_a.drain()
    assert [(a["evidence"]["destination"], a["evidence"]["day"]) for a in _mine(tenant_a)][-1] == ("192.0.2.77", "2026-11-12")
    assert len(_mine(tenant_a)) == 4
    # An empty internal list switches the rule off for the tenant, and says so.
    off = tenant_a.put(URL, {"internal_ranges": [], "allowed_destinations": [], "expected_version": 2}, role="tenant_admin").json()
    assert off["state"] == "not_configured"
    assert tenant_a.post("/imports/telemetry", {**body, "content": _eve(23, "10.20.0.11", "192.0.2.99", day=13)}).status_code == 201
    tenant_a.drain()
    assert len(_mine(tenant_a)) == 4


def test_the_rule_is_a_pure_function_of_the_record_and_the_settings():
    from datetime import UTC, datetime

    from packages.detection import destinations as D
    from packages.detection import rules as R
    inside, listed = D.networks(["10.20.0.0/16"], "internal", True), D.networks(["198.51.100.0/24"], "listed", False)
    ev = {"id": "e1", "asset_id": "a1", "event_class": "network", "source": "suricata-eve", "severity": "low",
          "observed_at": datetime(2026, 11, 10, 23, 59, tzinfo=UTC), "attributes": {"src_ip": "10.20.0.11", "dest_ip": "203.0.113.9"}}
    hit = R.eval_unlisted_destination("t", ev, inside, listed)
    assert hit["evidence"] == {"destination": "203.0.113.9", "day": "2026-11-10", "evidence_query": hit["evidence"]["evidence_query"]}
    assert R.eval_unlisted_destination("t", ev, [], listed) is None                    # not configured: nothing is decided
    assert R.eval_unlisted_destination("t", {**ev, "source": "wazuh-alerts"}, inside, listed) is None
    assert R.eval_unlisted_destination("t", {**ev, "event_class": "process"}, inside, listed) is None
    for attrs in ({"src_ip": "10.20.0.11"}, {"src_ip": "198.51.100.7", "dest_ip": "203.0.113.9"}, {"src_ip": "10.20.0.11", "dest_ip": "10.20.0.12"},
                  {"src_ip": "10.20.0.11", "dest_ip": "198.51.100.50"}, {"src_ip": "10.20.0.11", "dest_ip": "224.0.0.251"}):
        assert R.eval_unlisted_destination("t", {**ev, "attributes": attrs}, inside, listed) is None, attrs
    other_day = R.eval_unlisted_destination("t", {**ev, "observed_at": datetime(2026, 11, 11, 0, 0, tzinfo=UTC)}, inside, listed)
    assert other_day["dedup_key"] != hit["dedup_key"] and other_day["evidence"]["day"] == "2026-11-11"
    # The day is the UTC day, whatever offset the sensor wrote its time with: 23:30 at -02:00 is 01:30 the next day.
    from datetime import timedelta, timezone
    offset = R.eval_unlisted_destination("t", {**ev, "observed_at": datetime(2026, 11, 10, 23, 30, tzinfo=timezone(timedelta(hours=-2)))},
                                         inside, listed)
    assert offset["evidence"]["day"] == "2026-11-11" and offset["dedup_key"] == other_day["dedup_key"]


def test_an_ipv4_address_written_inside_ipv6_is_that_address_and_non_routable_destinations_are_their_own_group():
    from packages.detection import candidates as C
    assert str(C._address("::ffff:10.0.0.5")) == "10.0.0.5" and C._in(C._address("::ffff:10.0.0.5"), C._networks(["10.0.0.0/8"], "internal", True))
    assert C._address("not an address") is None and str(C._address("2001:db8::5")) == "2001:db8::5"
    for a in ("224.0.0.251", "ff02::1", "255.255.255.255", "127.0.0.1", "169.254.1.1", "fe80::1", "0.0.0.0", "::"):
        assert C._not_routable(C._address(a)), a
    for a in ("203.0.113.9", "8.8.8.8", "10.0.0.5", "2001:db8::5"):
        assert not C._not_routable(C._address(a)), a


def test_addresses_that_hide_an_ipv4_destination_are_read_as_that_address_and_unusable_ranges_are_refused():
    import pytest

    from packages.detection import destinations as D
    inside, listed = D.networks(["10.0.0.0/8"], "internal", True), D.networks(["8.8.4.0/24"], "listed", False)
    judge = lambda dst, src="10.1.1.1": D.classify("suricata-eve", {"src_ip": src, "dest_ip": dst}, inside, listed)   # noqa: E731
    # NAT64 (RFC 6052): how an IPv6-only network reaches an IPv4 address. It is judged as that IPv4 address.
    assert judge("64:ff9b::808:808")[0] == "candidate" and str(judge("64:ff9b::808:808")[1]) == "8.8.8.8"
    assert judge("64:ff9b::808:404")[0] == "destination_listed" and judge("64:ff9b::a00:1")[0] == "destination_internal"
    # A zone names an interface of the sensor's host: the same address with and without it is one destination.
    assert str(judge("2001:db8::1%eth0")[1]) == "2001:db8::1" == str(judge("2001:db8::1")[1])
    assert judge("0.5.5.5")[0] == "destination_not_routable"                      # "this network" is not a destination outside
    assert judge("8.8.8.8%x y")[0] == "no_usable_addresses"                       # only an IPv6 address has a zone
    # A range that would be stored and shown as working while it decides nothing is refused, for both lists and the replay.
    for bad in ("0.0.0.0/0", "::/0", "::ffff:10.0.0.0/104", "64:ff9b::/96", "fe80::%eth0/64", "64:ff9b::/64", "64:ff9b::/32", "::/1",
                "::fffe:0:0/95"):
        with pytest.raises(D.RangeInputError):
            D.networks([bad], "internal", False)
    assert [str(n) for n in D.networks(["10.1.2.3/8", " 192.0.2.7 "], "internal", False)] == ["10.0.0.0/8", "192.0.2.7/32"]


def test_unusable_ranges_are_refused_by_the_api_and_a_stored_one_is_left_out_and_named_while_the_rest_decide(tenant_a):
    tenant_a.seed()
    path = URL
    for bad in (["0.0.0.0/0"], ["::ffff:10.0.0.0/104"]):
        assert tenant_a.put(path, {"internal_ranges": bad, "allowed_destinations": [], "expected_version": 0}, role="tenant_admin").status_code == 422
    assert tenant_a.put(path, {"internal_ranges": ["10.0.0.0/8"], "allowed_destinations": ["0.0.0.0/0"], "expected_version": 0},
                        role="tenant_admin").status_code == 422
    assert tenant_a.put(path, {"internal_ranges": ["10.0.0.0/8"], "allowed_destinations": [], "expected_version": True},
                        role="tenant_admin").status_code == 422                   # a version is a number, not "true"
    assert tenant_a.put(path, {"internal_ranges": ["10.0.0.0/8"], "allowed_destinations": [], "expected_version": 0},
                        role="tenant_admin").status_code == 200
    # Entries this service would not store today (written before a check existed, by a restore or by hand). Each is left
    # out and named with its reason; the rule goes on judging with the others, and the import and the other rules run.
    with tenant_a.conn() as c:
        c.exec_driver_sql("""UPDATE destination_rule_settings SET internal_ranges = '["not-a-network", "10.20.0.0/16"]'::jsonb,
                             allowed_destinations = '["0.0.0.0/0", "198.51.100.0/24"]'::jsonb""")
    shown = tenant_a.get(path).json()
    assert shown["usable"] is False and shown["configured"] is True and shown["state"] == "configured" and "not used" in shown["state_note"]
    assert [(u["entry"], u["reason"].split(";")[0]) for u in shown["unused_entries"]] == [
        ("not-a-network", "a internal range is not an address or a network in CIDR form"),
        ("0.0.0.0/0", "a listed range covers every address")]
    body = {"format": "suricata-eve", "content": "\n".join(LINES), "asset_map": MAP, "classification": "synthetic"}
    assert tenant_a.post("/imports/telemetry", body).status_code == 201
    tenant_a.drain()
    # The usable entries decide: the same three alerts as with clean settings, and the unusable allow-all entry allowed nothing.
    assert len(_mine(tenant_a)) == 3
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM events WHERE source = 'suricata-eve'") == len(LINES)
        assert scalar(c, "SELECT count(*) FROM outbox WHERE processed_at IS NULL") == 0
    again = tenant_a.put(path, {"internal_ranges": ["10.20.0.0/16"], "allowed_destinations": ["198.51.100.0/24"],
                                "expected_version": shown["version"]}, role="tenant_admin")
    assert again.status_code == 200 and again.json()["usable"] is True and again.json()["unused_entries"] == []
