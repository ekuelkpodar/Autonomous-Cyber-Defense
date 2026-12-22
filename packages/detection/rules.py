"""Deterministic detection rules (pure functions). Each rule has a version, input schema,
window, severity mapping and dedup key definition. Test cases live in tests/test_detection.py."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from packages.core.hashing import sha256_bytes
from packages.detection import destinations


@dataclass(frozen=True)
class Rule:
    id: str
    version: str
    title: str
    input_schema: str
    window_seconds: int | None
    description: str
    # ATT&CK technique ids this rule's alerts are consistent with. A mapping chosen by the rule's
    # author: it describes what the pattern resembles, not what happened.
    techniques: tuple[str, ...] = ()
    # What kind of statement the mapping is for this rule, or why there is none.
    technique_note: str = ""


AUTH_BURST = Rule("auth-failure-burst", "2", "Repeated authentication failures on a known asset",
                  "event/1.0 authentication", 600,
                  "At least 5 authentication failures on one known asset within any 10-minute span of event "
                  "time (sliding, not aligned to the clock). Failures less than 10 minutes apart form one "
                  "episode, and an episode raises one alert that grows as events arrive.",
                  techniques=("T1110",),
                  technique_note="The pattern (many failed sign-ins on one asset in a short time) resembles "
                                 "password guessing. Mistyped passwords and misconfigured services produce it too.")
KEV_FINDING = Rule("kev-finding", "1", "Verified finding matches the KEV catalog",
                   "vulnerability_finding(status=open) + vulnerabilities.kev_listed", None,
                   "A confirmed (not candidate) inventory finding references a KEV-listed vulnerability.",
                   techniques=("T1190",),
                   technique_note="An exposure, not observed behaviour: nothing was seen being exploited. T1190 is "
                                  "the technique a known-exploited vulnerability most often serves when the affected "
                                  "software can be reached by an attacker; the rule does not check reachability, and "
                                  "some listed vulnerabilities are exploited in other ways.")
CONTROL_DRIFT = Rule("control-drift-reported", "1", "Reported security control drift",
                     "event/1.0 config_drift outcome=drift attributes.control_id", 86400,
                     "A source explicitly reported that a named control drifted on a known asset.",
                     technique_note="Deliberately not mapped. A drift report says a setting changed, not how or by "
                                    "whom; most drift is operational. Mapping it to a technique would suggest an "
                                    "adversary where none is indicated.")
SENSOR_ALERT = Rule("sensor-high-severity", "1", "A sensor reported a high-severity alert on a known asset",
                    "event/1.0 from an imported sensor file, severity high or critical, attributes.signature_id or rule_id", 3600,
                    "An event imported from a Suricata or Wazuh file carries the sensor's own alert at high or critical "
                    "severity. One alert per asset, sensor rule and clock hour. The platform relays the sensor's "
                    "judgement; it does not interpret the signature. The severity is this platform's banding of "
                    "the sensor's number (docs/integrations/telemetry-parsers.md).",
                    technique_note="Deliberately not mapped. A sensor signature can concern any technique or none, and "
                                   "this rule does not read what the signature means.")
UNLISTED_DESTINATION = Rule("unlisted-destination", "1", "A sensor record names an outside address that is not on the tenant's list",
                            "event/1.0 network from an imported Suricata or Zeek file, with a source and a destination address", 86400,
                            "A sensor record whose source address is inside the ranges the tenant calls internal and whose "
                            "destination address is outside them, outside the tenant's list of allowed destinations, and "
                            "routable. One alert per asset, destination address and day (UTC). The ranges and the list are the "
                            "tenant's stored settings; a tenant that has set no internal range gets no alert from this rule. "
                            "A sensor record is not a connection log: it shows that a sensor wrote a record about traffic, not "
                            "that a connection succeeded or that data was transferred.",
                            technique_note="Deliberately not mapped. An address that is not on a list is not a technique, and "
                                           "the record behind it is a sensor's own alert about something else.")
RULES = [AUTH_BURST, KEV_FINDING, CONTROL_DRIFT, SENSOR_ALERT, UNLISTED_DESTINATION]
SENSOR_SOURCES = {"suricata-eve": "signature_id", "wazuh-alerts": "rule_id"}   # source -> attribute naming the sensor's rule

AUTH_BURST_THRESHOLD = 5
AUTH_BURST_HIGH = 20


def window_start(ts: datetime, seconds: int) -> datetime:
    epoch = int(ts.astimezone(UTC).timestamp())
    return datetime.fromtimestamp(epoch - epoch % seconds, tz=UTC)


def dedup_key(tenant_id: str, rule: Rule, asset_id: str, window: datetime | None, *attrs: str) -> str:
    """tenant + rule version + asset + window + relevant normalized attributes."""
    parts = [str(tenant_id), f"{rule.id}@{rule.version}", str(asset_id),
             window.isoformat() if window else "-", *attrs]
    return sha256_bytes("|".join(parts).encode())


def burst_episodes(events: list[dict[str, Any]], threshold: int = AUTH_BURST_THRESHOLD,
                   window_seconds: int | None = None) -> list[dict[str, Any]]:
    """Group one asset's authentication failures into episodes and keep those that reach the
    threshold. An episode is a maximal run of failures in which consecutive events are less than
    the window apart; ``peak`` is the largest number of its events inside any half-open window
    [t, t + 10 min). Any 5 failures closer together than 10 minutes therefore always alert,
    wherever they fall on the clock. Order of the input does not matter.

    ``threshold`` and ``window_seconds`` default to the rule as shipped. Other values are only
    for replaying stored events against a candidate (packages/detection/replay.py)."""
    span = timedelta(seconds=window_seconds or AUTH_BURST.window_seconds or 600)
    hits = sorted((e for e in events if e["event_class"] == "authentication" and e["outcome"] == "failure"),
                  key=lambda e: (e["observed_at"], str(e["id"])))
    runs: list[list[dict[str, Any]]] = []
    for e in hits:
        if runs and e["observed_at"] - runs[-1][-1]["observed_at"] < span:
            runs[-1].append(e)
        else:
            runs.append([e])
    out = []
    for run in runs:
        peak, peak_start, lo = 0, run[0]["observed_at"], 0
        for hi, e in enumerate(run):
            while e["observed_at"] - run[lo]["observed_at"] >= span:
                lo += 1
            if hi - lo + 1 > peak:
                peak, peak_start = hi - lo + 1, run[lo]["observed_at"]
        if peak >= threshold:
            out.append({"start": run[0]["observed_at"], "end": run[-1]["observed_at"], "events": run,
                        "peak": peak, "peak_start": peak_start})
    return out


def eval_auth_burst(tenant_id: str, asset_id: str, episode: dict[str, Any],
                    existing_key: str | None = None) -> dict[str, Any]:
    """Alert candidate for one episode from ``burst_episodes``. ``existing_key`` is the dedup key of
    the alert already raised for this episode, if any: the episode's first event can change when
    late events arrive, so the key is fixed when the alert is first created and reused afterwards."""
    peak, total = episode["peak"], len(episode["events"])
    sev = "high" if peak >= AUTH_BURST_HIGH else "medium"
    return {
        "rule": AUTH_BURST, "severity": sev, "asset_id": asset_id,
        "dedup_key": existing_key or dedup_key(tenant_id, AUTH_BURST, asset_id, episode["start"],
                                               "authentication", "failure"),
        "title": f"{peak} authentication failures in 10 minutes",
        "window_start": episode["start"], "window_end": episode["end"],
        "reasons": [f"{peak} failure events within 10 minutes >= threshold {AUTH_BURST_THRESHOLD}",
                    f"severity {sev}: high at >= {AUTH_BURST_HIGH} events within 10 minutes",
                    f"episode of {total} failures with no gap of 10 minutes or more"],
        "event_ids": sorted(str(e["id"]) for e in episode["events"]),
        "evidence": {"event_count": total, "peak_count": peak, "peak_window_start": episode["peak_start"].isoformat(),
                     "episode_start": episode["start"].isoformat(), "episode_end": episode["end"].isoformat(),
                     "evidence_query": "events where asset, class=authentication, outcome=failure, in episode"},
    }


def eval_kev_finding(tenant_id: str, finding: dict[str, Any]) -> dict[str, Any] | None:
    if finding["status"] != "open" or not finding["kev_listed"]:
        return None
    return {
        "rule": KEV_FINDING, "severity": "high", "asset_id": str(finding["asset_id"]),
        "finding_id": str(finding["id"]), "kev_escalation": True,
        "dedup_key": dedup_key(tenant_id, KEV_FINDING, str(finding["asset_id"]), None,
                               finding["external_id"]),
        "title": f"KEV-listed vulnerability {finding['external_id']} confirmed on asset",
        "window_start": None, "window_end": None,
        "reasons": [f"finding status is open (match basis: {finding['match_basis']})",
                    f"{finding['external_id']} is listed in the KEV dataset "
                    f"({finding['vuln_namespace']} namespace)"],
        "event_ids": [],
        "evidence": {"vulnerability": finding["external_id"], "namespace": finding["vuln_namespace"],
                     "kev_date_added": str(finding.get("kev_date_added") or "")},
    }


def eval_control_drift(tenant_id: str, event: dict[str, Any]) -> dict[str, Any] | None:
    control = (event.get("attributes") or {}).get("control_id")
    if event["event_class"] != "config_drift" or event["outcome"] != "drift" or not control:
        return None
    win = window_start(event["observed_at"], CONTROL_DRIFT.window_seconds or 86400)
    sev = event["severity"] if event["severity"] in ("medium", "high", "critical") else "medium"
    return {
        "rule": CONTROL_DRIFT, "severity": sev, "asset_id": str(event["asset_id"]),
        "dedup_key": dedup_key(tenant_id, CONTROL_DRIFT, str(event["asset_id"]), win, str(control)),
        "title": f"Control drift reported: {control}",
        "window_start": win, "window_end": win + timedelta(seconds=86400),
        "reasons": [f"source {event['source']} reported drift for control {control}"],
        "event_ids": [str(event["id"])],
        "evidence": {"control_id": str(control),
                     "expected": (event.get("attributes") or {}).get("expected"),
                     "observed": (event.get("attributes") or {}).get("observed")},
    }


def eval_sensor_alert(tenant_id: str, event: dict[str, Any]) -> dict[str, Any] | None:
    attrs = event.get("attributes") or {}
    ident = attrs.get(SENSOR_SOURCES.get(event["source"], ""))
    if event["severity"] not in ("high", "critical") or ident in (None, ""):
        return None
    win = window_start(event["observed_at"], SENSOR_ALERT.window_seconds or 3600)
    level = attrs.get("tool_severity", attrs.get("rule_level"))
    return {
        "rule": SENSOR_ALERT, "severity": event["severity"], "asset_id": str(event["asset_id"]),
        "dedup_key": dedup_key(tenant_id, SENSOR_ALERT, str(event["asset_id"]), win, event["source"], str(ident)),
        "title": f"Sensor alert relayed: {event['source']} rule {ident}",
        "window_start": win, "window_end": win + timedelta(seconds=3600),
        "reasons": [f"source {event['source']} reported its rule {ident} at its own level {level}",
                    f"that level is banded as {event['severity']} by this platform's parser",
                    "relayed as reported: the platform has not examined what the sensor rule detects"],
        "event_ids": [str(event["id"])],
        "evidence": {"source": event["source"], "sensor_rule": str(ident), "sensor_level": level},
    }


def eval_unlisted_destination(tenant_id: str, event: dict[str, Any], inside: list[Any], listed: list[Any]) -> dict[str, Any] | None:
    """``inside`` and ``listed`` are the tenant's stored networks. With no internal range nothing can be decided, and
    nothing is raised."""
    if not inside or event["event_class"] != "network" or event["source"] not in destinations.SOURCES:
        return None
    group, dst, _port = destinations.classify(event["source"], event.get("attributes"), inside, listed)
    if group != "candidate":
        return None
    win = window_start(event["observed_at"], UNLISTED_DESTINATION.window_seconds or 86400)
    return {
        "rule": UNLISTED_DESTINATION, "severity": "low", "asset_id": str(event["asset_id"]),
        "dedup_key": dedup_key(tenant_id, UNLISTED_DESTINATION, str(event["asset_id"]), win, str(dst)),
        "title": f"Sensor record names an outside address not on the list: {dst}",
        "window_start": win, "window_end": win + timedelta(seconds=86400),
        "reasons": [f"a {event['source']} record has a source address inside the tenant's internal ranges",
                    f"its destination {dst} is outside those ranges and not on the tenant's list of allowed destinations",
                    "a sensor record is not a connection log: it does not show that a connection succeeded or that data was transferred"],
        "event_ids": [str(event["id"])],
        # The same for every record of this asset, destination and day, so further records add events, not changes.
        "evidence": {"destination": str(dst), "day": win.date().isoformat(),
                     "evidence_query": "sensor records of this asset naming this destination on this day"},
    }
