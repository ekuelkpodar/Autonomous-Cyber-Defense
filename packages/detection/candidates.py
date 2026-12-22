"""The destination rule's replay: its logic evaluated on stored events on request, with ranges the requester supplies.

``unlisted-destination`` was built as a replay only (owner decision D-10, 2026-12-21). On 2026-12-22 the owner made
it a shipped rule (``rules.UNLISTED_DESTINATION``), which uses the ranges and the list the tenant stored. This module
stays what it was: a read-only replay with ranges from the request, kept nowhere. The detection engine does not
import it, and nothing here writes. Rule and replay judge a record with the same function (``destinations.classify``).

What it reads, and so what it can see: the events the sensor-file parsers stored, which are a sensor's alerts and
notices, not connection logs. A destination no sensor wrote a record about is not here at all. A record says a
sensor saw traffic it had a rule for; it does not say data was transferred, that the connection succeeded, or why.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows
from packages.detection import destinations as D
from packages.detection.destinations import ADDRESS_FIELDS, MAX_NETWORKS, SOURCES  # noqa: F401 - part of this module's surface

CANDIDATE_VERSION = "candidate-replay-1.0"
MAX_EVENTS = 200_000
SAMPLE = 20
SHIPPED_AS = "unlisted-destination@1"
UNLISTED_DESTINATION = {
    "id": "unlisted-destination", "status": "shipped_as_rule", "shipped_as": SHIPPED_AS, "mode": "replay_only", "decision": "D-10",
    "title": "A sensor record names an outside address that is not on the supplied list",
    "input": "event/1.0 network from an imported Suricata or Zeek file, with a source and a destination address",
    "logic": ("A stored sensor record whose source address is inside the ranges the requester calls internal and whose "
              "destination address is outside them and outside the supplied list. One candidate alert per asset, destination "
              "address and day (UTC). The ranges and the list are the requester's input for one replay; nothing keeps them. "
              "The shipped rule of the same name uses the ranges and the list the tenant stored instead."),
    "technique_note": ("Deliberately not mapped. An address that is not on a list is not a technique, and the record "
                       "behind it is a sensor's own alert about something else."),
    "false_positive_sources": ["a legitimate service missing from the list", "address translation that hides the real source",
                               "an asset map that names the asset from the other end of the record"],
}
CANDIDATES = (UNLISTED_DESTINATION,)
CAVEATS = [
    "This replay changed nothing and wrote no alert. The shipped rule of the same name does raise alerts, from the tenant's stored settings.",
    "Only sensor alerts and notices are read, not connection logs: a destination no sensor wrote a record about is not seen.",
    "A record does not say that a connection succeeded or that data was transferred, and says nothing about intent.",
    "The asset is the one the operator's map named for the record; the rule does not know which address it was mapped from.",
    "The alerts counted here are what the supplied ranges would give; nobody has judged them and their quality is unknown.",
    "The internal ranges and the list are what the requester supplied for this replay; they are not stored.",
]


CandidateInputError = D.RangeInputError      # the ranges or list supplied for a replay cannot be used


class ReplayTooLarge(ValueError):
    """More events match than one replay may read; the caller must narrow the interval."""


_networks, _address, _not_routable, _in = D.networks, D.address, D.not_routable, D.within


def replay_unlisted_destination(conn: Connection, internal: list[str], allowed: list[str], since: datetime | None = None,
                                until: datetime | None = None, max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Which candidate alerts the rule would raise on the stored sensor records. Read-only; every record read is counted
    in exactly one group."""
    inside, listed = _networks(internal, "internal", True), _networks(allowed, "listed", False)
    evs = rows(conn, """SELECT id, asset_id, source, observed_at, attributes FROM events
                        WHERE event_class = 'network' AND source = ANY(:src)
                          AND (CAST(:s AS timestamptz) IS NULL OR observed_at >= :s)
                          AND (CAST(:u AS timestamptz) IS NULL OR observed_at < :u)
                        ORDER BY observed_at, id LIMIT :n""", src=list(SOURCES), s=since, u=until, n=max_events + 1)
    if len(evs) > max_events:
        raise ReplayTooLarge(f"more than {max_events} events match; narrow the interval")
    groups = dict.fromkeys(D.GROUPS, 0)
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in evs:
        group, dst, port = D.classify(e["source"], e["attributes"], inside, listed)
        groups[group] += 1                          # every record read is in exactly one group
        if group != "candidate":
            continue
        day = e["observed_at"].astimezone(UTC).date().isoformat()
        hit = found.setdefault((str(e["asset_id"]), str(dst), day), {"asset_id": str(e["asset_id"]), "destination": str(dst), "day": day,
                                                                   "records": 0, "sources": set(), "ports": set(),
                                                                   "first": e["observed_at"], "last": e["observed_at"]})
        hit["records"] += 1
        hit["sources"].add(e["source"])
        if port is not None:
            hit["ports"].add(port)
        hit["last"] = max(hit["last"], e["observed_at"])
    alerts = sorted(found.values(), key=lambda h: (-h["records"], h["day"], h["asset_id"], h["destination"]))
    times = [e["observed_at"] for e in evs]
    return {
        "replay_version": CANDIDATE_VERSION, "rule": UNLISTED_DESTINATION, "changes_rule": False, "writes_alerts": False,
        "shipped": SHIPPED_AS,
        "shipped_note": "The shipped rule judges records with the tenant's stored ranges as they are imported. This replay uses the "
                        "ranges in the request on stored records and is not compared with the alerts the rule raised.",
        "supplied": {"internal_ranges": len(inside), "listed_ranges": len(listed)},
        "interval": {"since": since.isoformat() if since else None, "until": until.isoformat() if until else None,
                     "first_event": min(times).isoformat() if times else None, "last_event": max(times).isoformat() if times else None},
        "events_replayed": len(evs), "records": groups,
        "candidate": {"alerts": len(alerts), "assets": len({a["asset_id"] for a in alerts}),
                      "destinations": len({a["destination"] for a in alerts})},
        "judgements": {"judged": 0, "sufficient": False, "note": "No candidate alert has been judged; nothing here estimates its quality."},
        "samples": [{"asset_id": a["asset_id"], "destination": a["destination"], "day": a["day"], "records": a["records"],
                     "sources": sorted(a["sources"]), "destination_ports": sorted(a["ports"])[:10],
                     "first": a["first"].isoformat(), "last": a["last"].isoformat()} for a in alerts[:SAMPLE]],
        "caveats": CAVEATS,
    }
