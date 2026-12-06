"""Deterministic detection rules (pure functions). Each rule has a version, input schema,
window, severity mapping and dedup key definition. Test cases live in tests/test_detection.py."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from packages.core.hashing import sha256_bytes


@dataclass(frozen=True)
class Rule:
    id: str
    version: str
    title: str
    input_schema: str
    window_seconds: int | None
    description: str


AUTH_BURST = Rule("auth-failure-burst", "1", "Repeated authentication failures on a known asset",
                  "event/1.0 authentication", 600,
                  "At least 5 authentication failures on one known asset within one 10-minute "
                  "event-time window (tumbling, UTC-aligned).")
KEV_FINDING = Rule("kev-finding", "1", "Verified finding matches the KEV catalog",
                   "vulnerability_finding(status=open) + vulnerabilities.kev_listed", None,
                   "A confirmed (not candidate) inventory finding references a KEV-listed vulnerability.")
CONTROL_DRIFT = Rule("control-drift-reported", "1", "Reported security control drift",
                     "event/1.0 config_drift outcome=drift attributes.control_id", 86400,
                     "A source explicitly reported that a named control drifted on a known asset.")
RULES = [AUTH_BURST, KEV_FINDING, CONTROL_DRIFT]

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


def eval_auth_burst(tenant_id: str, asset_id: str, win: datetime,
                    events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """``events``: all authentication failures for the asset inside [win, win+10m)."""
    end = win + timedelta(seconds=AUTH_BURST.window_seconds or 0)
    hits = [e for e in events if e["event_class"] == "authentication" and e["outcome"] == "failure"
            and win <= e["observed_at"] < end]
    if len(hits) < AUTH_BURST_THRESHOLD:
        return None
    sev = "high" if len(hits) >= AUTH_BURST_HIGH else "medium"
    return {
        "rule": AUTH_BURST, "severity": sev, "asset_id": asset_id,
        "dedup_key": dedup_key(tenant_id, AUTH_BURST, asset_id, win, "authentication", "failure"),
        "title": f"{len(hits)} authentication failures in 10 minutes",
        "window_start": win, "window_end": end,
        "reasons": [f"{len(hits)} failure events >= threshold {AUTH_BURST_THRESHOLD}",
                    f"severity {sev}: high at >= {AUTH_BURST_HIGH} events"],
        "event_ids": sorted(str(e["id"]) for e in hits),
        "evidence": {"event_count": len(hits),
                     "evidence_query": "events where asset, class=authentication, outcome=failure, in window"},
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
