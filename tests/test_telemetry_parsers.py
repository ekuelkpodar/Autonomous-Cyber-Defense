"""Offline telemetry parsers: three formats become normalized events through the ordinary import;
what cannot become an event is reported, never guessed and never dropped silently."""
import json

import pytest

from packages.connectors import telemetry as tp
from packages.core.db import rows
from packages.domain.contracts import EventIn
from tests.conftest import ROOT

FX = ROOT / "fixtures/synthetic/telemetry"
MAP = {"10.20.0.11": "demo-web-01", "10.20.0.12": "demo-workstation-01", "demo-workstation-01": "demo-workstation-01"}


def read(name):
    return (FX / name).read_text()


@pytest.mark.parametrize("fmt,name,parsed,rejected,skipped", [
    ("suricata-eve", "suricata_eve.json", 3, 1, {"event_type flow": 1}),
    ("zeek-notice", "zeek_notice.json", 2, 1, {}),
    ("wazuh-alerts", "wazuh_alerts.json", 7, 1, {}),
])
def test_each_format_yields_valid_events_and_accounts_for_every_line(fmt, name, parsed, rejected, skipped):
    out = tp.parse(fmt, read(name), MAP, "synthetic")
    assert (len(out.events), len(out.rejected), out.skipped) == (parsed, rejected, skipped)
    assert out.lines == parsed + rejected + sum(skipped.values())
    for ev in out.events:
        EventIn.model_validate(ev)                       # the contract the import enforces
        assert ev["source"] == fmt and ev["attributes"]["parser"] == tp.PARSER_VERSION
        assert ev["evidence_ref"].startswith(f"{fmt}:line:")
    assert tp.parse(fmt, read(name), MAP, "synthetic").events == out.events      # deterministic ids


def test_mapping_choices_are_the_declared_ones():
    sur = tp.parse("suricata-eve", read("suricata_eve.json"), MAP).events
    assert [e["severity"] for e in sur] == ["high", "medium", "low"]
    assert [e["attributes"]["tool_severity"] for e in sur] == [1, 2, 3]
    assert {e["event_class"] for e in sur} == {"network"} and sur[0]["outcome"] == "allowed"
    zeek = tp.parse("zeek-notice", read("zeek_notice.json"), MAP).events
    assert [e["observed_at"][:19] for e in zeek] == ["2026-11-10T09:00:00", "2026-11-10T09:10:23"]   # epoch and ISO
    assert {e["severity"] for e in zeek} == {"low"}
    wz = tp.parse("wazuh-alerts", read("wazuh_alerts.json"), MAP).events
    assert [(e["event_class"], e["outcome"]) for e in wz] == [("authentication", "failure")] * 6 + [("file", None)]
    assert wz[0]["observed_at"].startswith("2026-11-10T09:00:44.830")
    assert [tp.wazuh_severity(n) for n in (0, 3, 4, 6, 7, 11, 12, 14, 15, 16)] == \
        ["info", "info", "low", "low", "medium", "medium", "high", "high", "critical", "critical"]


def test_raw_lines_payloads_and_user_names_are_not_kept():
    for fmt, name in (("suricata-eve", "suricata_eve.json"), ("wazuh-alerts", "wazuh_alerts.json")):
        text = json.dumps(tp.parse(fmt, read(name), MAP).events)
        for secret in ("U1lOVEhFVElD", "must not be stored", "synthetic-user", "synthetic-manager"):
            assert secret not in text


def test_an_unmapped_or_malformed_record_is_rejected_with_its_line_and_reason():
    out = tp.parse("suricata-eve", read("suricata_eve.json"), MAP)
    assert out.rejected == [{"line": 5, "reason": "no asset mapped for 203.0.113.10 or 203.0.113.9"}]
    assert tp.parse("suricata-eve", read("suricata_eve.json"), {}).events == []
    bad = "\n".join(["{not json", "[1]", json.dumps({"rule": {"id": "1", "level": 99}, "agent": {"name": "demo-workstation-01"},
                     "timestamp": "2026-11-10T09:00:00+0000"}),
                     json.dumps({"rule": {"id": "1", "level": 3}, "agent": {"name": "demo-workstation-01"}, "timestamp": "10 Nov"}),
                     json.dumps({"rule": {"id": "1", "level": 3}, "agent": {"name": "demo-workstation-01"},
                                 "timestamp": "2026-11-10T09:00:00"}), "x" * (tp.MAX_LINE_CHARS + 1)])
    reasons = [r["reason"] for r in tp.parse("wazuh-alerts", bad, MAP).rejected]
    assert reasons == ["not JSON", "not a JSON object", "rule.level is not a whole number from 0 to 16",
                       "timestamp is not ISO 8601", "timestamp has no time zone",
                       f"line longer than {tp.MAX_LINE_CHARS} characters"]
    with pytest.raises(tp.FileTooLarge):
        tp.parse("zeek-notice", "{}\n" * 11, MAP, max_lines=10)


def test_a_line_repeated_in_one_file_is_one_event():
    line = read("zeek_notice.json").splitlines()[0]
    out = tp.parse("zeek-notice", f"{line}\n{line}\n", MAP)
    assert len(out.events) == 1 and out.skipped == {"repeated in this file": 1}


def test_import_stores_events_runs_detection_and_replay_adds_nothing(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    body = {"format": "wazuh-alerts", "content": read("wazuh_alerts.json"), "asset_map": MAP, "classification": "synthetic"}
    r = tenant_a.post("/imports/telemetry", body)
    assert r.status_code == 201, r.text
    out = r.json()
    assert (out["lines"], out["parsed"], out["rejected"]) == (8, 7, 1)
    assert out["rejected_sample"] == [{"line": 8, "reason": "no asset mapped for synthetic-manager or 000"}]
    assert (out["import_job"]["accepted"], out["import_job"]["quarantined"]) == (7, 0)
    tenant_a.drain()
    alerts = tenant_a.get("/alerts").json()["items"]
    burst = [a for a in alerts if a["rule_id"] == "auth-failure-burst"]
    assert len(burst) == 1                                                 # six synthetic failures in ten minutes
    again = tenant_a.post("/imports/telemetry", body).json()["import_job"]
    assert (again["accepted"], again["duplicates"]) == (0, 7)
    tenant_a.drain()
    assert len(tenant_a.get("/alerts").json()["items"]) == len(alerts)
    with tenant_a.conn() as c:
        ev = rows(c, "SELECT source, classification, attributes FROM events ORDER BY observed_at")
    assert len(ev) == 7 and {e["source"] for e in ev} == {"wazuh-alerts"} and {e["classification"] for e in ev} == {"synthetic"}
    assert "full_log" not in json.dumps([e["attributes"] for e in ev])
    assert tenant_b.get("/events").json()["items"] == []                    # nothing crosses the tenant boundary


def test_a_mapped_asset_the_tenant_does_not_have_is_quarantined_by_the_import(tenant_a, tenant_b):
    tenant_a.seed(events=False)
    r = tenant_b.post("/imports/telemetry", {"format": "zeek-notice", "content": read("zeek_notice.json"), "asset_map": MAP})
    job = r.json()["import_job"]
    assert (job["accepted"], job["quarantined"]) == (0, 2)                  # tenant B has no such assets
    assert tenant_a.get("/events").json()["items"] == []


def test_route_limits_permissions_and_format_listing(tenant_a):
    tenant_a.seed(events=False)
    body = {"format": "zeek-notice", "content": "{}\n" * 5001, "asset_map": MAP}
    assert tenant_a.post("/imports/telemetry", body).status_code == 413
    assert tenant_a.post("/imports/telemetry", {**body, "format": "pcap"}).status_code == 422
    assert tenant_a.post("/imports/telemetry", {**body, "content": "{}"}, role="viewer").status_code == 403
    f = tenant_a.get("/imports/telemetry/formats").json()
    assert [x["format"] for x in f["formats"]] == ["suricata-eve", "zeek-notice", "wazuh-alerts"]
    assert "synthetic files only" in f["note"] and all("parse" not in x for x in f["formats"])


def test_cli_dry_run_stores_nothing(tenant_a, tmp_path, capsys):
    from scripts.telemetry_import import main
    tenant_a.seed(events=False)
    m = tmp_path / "map.json"
    m.write_text(json.dumps(MAP))
    args = ["--tenant", tenant_a.slug, "--format", "suricata-eve", "--asset-map", str(m), str(FX / "suricata_eve.json")]
    assert main([*args, "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["parsed"] == 3
    assert tenant_a.get("/events").json()["items"] == []
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["accepted"] == 3
    assert len(tenant_a.get("/events").json()["items"]) == 3


def test_sensor_relay_rule_is_a_pure_function_of_one_event():
    from datetime import UTC, datetime

    from packages.detection import rules as R
    ev = {"id": "e1", "asset_id": "a1", "source": "suricata-eve", "severity": "high", "event_class": "network",
          "observed_at": datetime(2026, 11, 10, 9, 0, 11, tzinfo=UTC), "attributes": {"signature_id": 9000001, "tool_severity": 1}}
    cand = R.eval_sensor_alert("t", ev)
    assert cand["title"] == "Sensor alert relayed: suricata-eve rule 9000001" and cand["severity"] == "high"
    assert cand["window_start"] == datetime(2026, 11, 10, 9, tzinfo=UTC) and "has not examined" in cand["reasons"][2]
    assert R.eval_sensor_alert("t", {**ev, "observed_at": ev["observed_at"].replace(minute=59)})["dedup_key"] == cand["dedup_key"]
    assert R.eval_sensor_alert("t", {**ev, "observed_at": ev["observed_at"].replace(hour=10)})["dedup_key"] != cand["dedup_key"]
    assert R.eval_sensor_alert("t", {**ev, "severity": "medium"}) is None            # only the sensor's top bands
    assert R.eval_sensor_alert("t", {**ev, "source": "test-fixture"}) is None        # only imported sensor files
    assert R.eval_sensor_alert("t", {**ev, "source": "zeek-notice"}) is None         # a notice carries no severity
    assert R.eval_sensor_alert("t", {**ev, "attributes": {}}) is None
    assert R.SENSOR_ALERT.techniques == () and "Deliberately not mapped" in R.SENSOR_ALERT.technique_note


def test_a_high_severity_sensor_alert_is_relayed_once_per_asset_rule_and_hour(tenant_a):
    tenant_a.seed(events=False)
    body = {"format": "suricata-eve", "content": read("suricata_eve.json"), "asset_map": MAP, "classification": "synthetic"}
    assert tenant_a.post("/imports/telemetry", body).status_code == 201
    tenant_a.drain()
    relayed = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "sensor-high-severity"]
    assert len(relayed) == 1                                 # three alert records; only the one at sensor level 1
    a = tenant_a.get(f"/alerts/{relayed[0]['id']}").json()
    assert a["severity"] == "high" and a["asset_id"] == tenant_a.asset_id("demo-web-01") and len(a["events"]) == 1
    assert a["evidence"] == {"source": "suricata-eve", "sensor_rule": "9000001", "sensor_level": 1}
    line = json.loads(read("suricata_eve.json").splitlines()[0])
    line.update(flow_id=7777, timestamp="2026-11-10T09:40:00.000000+0000")          # same signature, same hour
    wz = json.dumps({"timestamp": "2026-11-10T09:30:00.000+0000", "rule": {"level": 13, "description": "SYNTHETIC", "id": "990009",
                     "groups": ["synthetic"]}, "agent": {"id": "001", "name": "demo-workstation-01"}, "id": "1794301200.900"})
    tenant_a.post("/imports/telemetry", {**body, "content": json.dumps(line)})
    tenant_a.post("/imports/telemetry", {**body, "format": "wazuh-alerts", "content": wz})
    tenant_a.post("/imports/telemetry", body)                                       # replay
    tenant_a.drain()
    relayed = [a for a in tenant_a.get("/alerts").json()["items"] if a["rule_id"] == "sensor-high-severity"]
    assert sorted(x["title"] for x in relayed) == ["Sensor alert relayed: suricata-eve rule 9000001",
                                                   "Sensor alert relayed: wazuh-alerts rule 990009"]
    assert len(tenant_a.get(f"/alerts/{a['id']}").json()["events"]) == 2            # the second event joined the same alert
    rules = {r["id"]: r for r in tenant_a.get("/detection-rules").json()["items"]}
    assert rules["sensor-high-severity"]["techniques"] == []
