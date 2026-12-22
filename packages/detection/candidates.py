"""Candidate rules: evaluated on stored events on request, never run by detection, never raising an alert.

``unlisted-destination`` is the first rule that interprets network records instead of relaying a sensor's own
verdict (owner decision D-10, 2026-12-21: build it, replay only, results to the owner before it raises anything).
It is not in ``rules.RULES`` and the detection engine does not import this module. Nothing here writes.

What it reads, and so what it can see: the events the sensor-file parsers stored, which are a sensor's alerts and
notices, not connection logs. A destination no sensor wrote a record about is not here at all. A record says a
sensor saw traffic it had a rule for; it does not say data was transferred, that the connection succeeded, or why.
"""
import ipaddress
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows

CANDIDATE_VERSION = "candidate-replay-1.0"
MAX_EVENTS = 200_000
MAX_NETWORKS = 50
SAMPLE = 20
SOURCES = ("suricata-eve", "zeek-notice")
# The attribute names each parser stores the two addresses under (packages/connectors/telemetry.py).
ADDRESS_FIELDS = {"suricata-eve": ("src_ip", "dest_ip", "dest_port"), "zeek-notice": ("src", "dst", "port")}
UNLISTED_DESTINATION = {
    "id": "unlisted-destination", "status": "candidate", "mode": "replay_only", "decision": "D-10",
    "title": "A sensor record names an outside address that is not on the supplied list",
    "input": "event/1.0 network from an imported Suricata or Zeek file, with a source and a destination address",
    "logic": ("A stored sensor record whose source address is inside the ranges the requester calls internal and whose "
              "destination address is outside them and outside the supplied list. One candidate alert per asset, destination "
              "address and day (UTC). The ranges and the list are the requester's input for one replay; nothing keeps them."),
    "technique_note": ("Deliberately not mapped. An address that is not on a list is not a technique, and the record "
                       "behind it is a sensor's own alert about something else."),
    "false_positive_sources": ["a legitimate service missing from the list", "address translation that hides the real source",
                               "an asset map that names the asset from the other end of the record"],
}
CANDIDATES = (UNLISTED_DESTINATION,)
CAVEATS = [
    "Nothing was changed: no alert was written and no rule exists that would write one.",
    "Only sensor alerts and notices are read, not connection logs: a destination no sensor wrote a record about is not seen.",
    "A record does not say that a connection succeeded or that data was transferred, and says nothing about intent.",
    "The asset is the one the operator's map named for the record; the rule does not know which address it was mapped from.",
    "Candidate alerts were never raised, so nobody has judged them and their quality is unknown.",
    "The internal ranges and the list are what the requester supplied for this replay; they are not stored.",
]


class CandidateInputError(ValueError):
    """The ranges or list supplied for a replay cannot be used."""


class ReplayTooLarge(ValueError):
    """More events match than one replay may read; the caller must narrow the interval."""


def _networks(items: list[str], what: str, required: bool) -> list[Any]:
    if required and not items:
        raise CandidateInputError(f"at least one {what} range is needed")
    if len(items) > MAX_NETWORKS:
        raise CandidateInputError(f"more than {MAX_NETWORKS} {what} ranges")
    try:
        return [ipaddress.ip_network(str(i).strip(), strict=False) for i in items]
    except ValueError:
        raise CandidateInputError(f"a {what} range is not an address or a network in CIDR form") from None


def _address(value: Any) -> Any:
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    # An IPv4 address written inside IPv6 (::ffff:10.0.0.5) is that IPv4 address.
    return getattr(addr, "ipv4_mapped", None) or addr


def _not_routable(addr: Any) -> bool:
    """Multicast, loopback, link-local, unspecified and reserved (which holds broadcast): not a destination outside."""
    return addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_reserved


def _in(addr: Any, nets: list[Any]) -> bool:
    return any(addr.version == n.version and addr in n for n in nets)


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
    groups = {"candidate": 0, "no_usable_addresses": 0, "source_not_internal": 0, "destination_internal": 0, "destination_listed": 0,
              "destination_not_routable": 0}
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in evs:
        attrs = e["attributes"] or {}
        f_src, f_dst, f_port = ADDRESS_FIELDS[e["source"]]
        src, dst = _address(attrs.get(f_src)), _address(attrs.get(f_dst))
        if src is None or dst is None:
            groups["no_usable_addresses"] += 1      # cannot be decided; not counted as clean
        elif not _in(src, inside):
            groups["source_not_internal"] += 1
        elif _in(dst, inside):
            groups["destination_internal"] += 1
        elif _in(dst, listed):
            groups["destination_listed"] += 1
        elif _not_routable(dst):
            groups["destination_not_routable"] += 1
        else:
            groups["candidate"] += 1
            day = e["observed_at"].astimezone(UTC).date().isoformat()
            hit = found.setdefault((str(e["asset_id"]), str(dst), day), {"asset_id": str(e["asset_id"]), "destination": str(dst), "day": day,
                                                                       "records": 0, "sources": set(), "ports": set(),
                                                                       "first": e["observed_at"], "last": e["observed_at"]})
            hit["records"] += 1
            hit["sources"].add(e["source"])
            if isinstance(attrs.get(f_port), int):
                hit["ports"].add(attrs[f_port])
            hit["last"] = max(hit["last"], e["observed_at"])
    alerts = sorted(found.values(), key=lambda h: (-h["records"], h["day"], h["asset_id"], h["destination"]))
    times = [e["observed_at"] for e in evs]
    return {
        "replay_version": CANDIDATE_VERSION, "rule": UNLISTED_DESTINATION, "changes_rule": False, "writes_alerts": False,
        "shipped": None, "shipped_note": "No shipped rule interprets these records; there is nothing to compare the candidate with.",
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
