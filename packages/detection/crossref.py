"""Alerts on one asset that rest on records from different origins (capability 022). Read-only.

An origin is where an alert's evidence came from: the sources of the events linked to it, or, for an alert that rests on
no event, the kind of record its rule reads (an inventory finding, for instance). Alerts are put side by side when they
name the same asset and at least two origins are among them. That is all the grouping says:

* the relation is inferred from a shared asset (and, where both alerts carry a time window, from how far apart the windows
  are). Nothing shows that the alerts belong to one activity, and a group is never called an attack or an incident;
* every alert in a group is shown with the reasons and evidence it was stored with, so the grouping can be checked;
* nothing is written: no alert, no incident, no label, no score. The detection engine does not import this module.
"""
from datetime import timedelta
from typing import Any

from sqlalchemy.engine import Connection

from packages.core.db import rows

CROSSREF_VERSION = "alert-crossref-1.0"
ALERT_CAP = 2_000           # open and acknowledged alerts read; above it no group is formed
LINK_CAP = 20_000           # alert-to-event-source pairs read
DEFAULT_HOURS, MAX_HOURS = 24, 168
# What a rule reads when its alert is linked to no event. A rule that is not listed is its own origin, named by its id.
RULE_READS = {"kev-finding": "inventory finding", "auth-failure-burst": "authentication events", "control-drift-reported": "configuration report",
              "sensor-high-severity": "sensor alert", "unlisted-destination": "sensor network record"}
_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

_ALERTS = """
SELECT al.id::text AS id, al.rule_id, al.severity, al.status, al.title, al.reasons, al.evidence, al.window_start, al.window_end,
       al.asset_id::text AS asset_id, a.external_id AS asset_external_id, a.name AS asset_name,
       (SELECT ia.incident_id::text FROM incident_alerts ia WHERE ia.alert_id = al.id ORDER BY ia.incident_id LIMIT 1) AS incident_id
FROM alerts al JOIN assets a ON a.id = al.asset_id
WHERE al.status IN ('open', 'acknowledged') ORDER BY al.id LIMIT :n"""
_SOURCES = """SELECT DISTINCT ae.alert_id::text AS alert_id, e.source FROM alert_events ae JOIN events e ON e.id = ae.event_id
              WHERE ae.alert_id = ANY(CAST(:a AS uuid[])) LIMIT :n"""

CAUTION = ("Alerts are shown together because they name the same asset and rest on records from different origins. That is an "
           "inferred relation, not an observed one: nothing here shows the alerts are one activity, and no group is an incident "
           "until a person opens one.")


def groups(conn: Connection, hours: int = DEFAULT_HOURS) -> dict[str, Any]:
    base = {"crossref_version": CROSSREF_VERSION, "caution": CAUTION, "hours": hours,
            "read_limits": {"alerts": ALERT_CAP, "alert_event_sources": LINK_CAP},
            "basis": "same asset; at least two origins among the alerts"}
    alerts = rows(conn, _ALERTS, n=ALERT_CAP + 1)
    if len(alerts) > ALERT_CAP:
        return {**base, "complete": None, "groups": [],
                "reason": f"More than {ALERT_CAP} open or acknowledged alerts; no group was formed from a part of them."}
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for a in alerts:
        by_asset.setdefault(a["asset_id"], []).append(a)
    several = [a for found in by_asset.values() if len(found) > 1 for a in found]
    links = rows(conn, _SOURCES, a=[a["id"] for a in several], n=LINK_CAP + 1) if several else []
    if len(links) > LINK_CAP:
        return {**base, "complete": None, "groups": [],
                "reason": "The alerts are linked to more event sources than one request reads; no group was formed."}
    sources: dict[str, list[str]] = {}
    for link in links:
        sources.setdefault(link["alert_id"], []).append(link["source"])
    out = []
    for asset_id, found in by_asset.items():
        if len(found) < 2:
            continue
        shown = []
        for a in sorted(found, key=lambda a: (a["window_start"] is None, a["window_start"], a["id"])):
            from_events = sorted(set(sources.get(a["id"], [])))
            shown.append({"id": a["id"], "rule_id": a["rule_id"], "severity": a["severity"], "status": a["status"], "title": a["title"],
                          "origins": from_events or [RULE_READS.get(a["rule_id"], f"rule {a['rule_id']}")],
                          "origin_from": "sources of the linked events" if from_events else "what the rule reads; no event is linked",
                          "window": None if a["window_start"] is None else {"start": a["window_start"], "end": a["window_end"]},
                          "reasons": a["reasons"], "evidence": a["evidence"], "incident_id": a["incident_id"]})
        origins = sorted({o for s in shown for o in s["origins"]})
        if len(origins) < 2:
            continue
        timed = [a for a in found if a["window_start"] is not None and a["window_end"] is not None]
        # Whether any two alerts of different origin lie within the asked number of hours of each other. With fewer than
        # two time windows there is nothing to compare, which is said rather than counted as "close" or "far apart".
        near = None
        if len(timed) >= 2:
            near = False
            origin_of = {s["id"]: set(s["origins"]) for s in shown}
            for i, x in enumerate(timed):
                for y in timed[i + 1:]:
                    gap = max(x["window_start"], y["window_start"]) - min(x["window_end"], y["window_end"])
                    if origin_of[x["id"]] != origin_of[y["id"]] and gap <= timedelta(hours=hours):
                        near = True
        out.append({"asset": {"id": asset_id, "external_id": found[0]["asset_external_id"], "name": found[0]["asset_name"]},
                    "origins": origins, "alerts": shown,
                    "time": {"alerts_with_a_window": len(timed), "alerts_without_a_window": len(found) - len(timed),
                             "different_origins_within_hours": near},
                    "incidents": sorted({s["incident_id"] for s in shown if s["incident_id"]}),
                    "highest_severity": max((a["severity"] for a in found), key=lambda s: _RANK.get(s, 0))})
    out.sort(key=lambda g: (-len(g["origins"]), -_RANK.get(g["highest_severity"], 0), g["asset"]["name"], g["asset"]["id"]))
    return {**base, "complete": True, "groups": out, "alerts_read": len(alerts),
            "order": "number of origins, then highest severity, then asset name; a sort for reading"}
