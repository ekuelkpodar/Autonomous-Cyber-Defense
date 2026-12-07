"""Replay stored events against a candidate version of a rule, without changing anything.

This is the evidence step of a reviewed rule change. It answers: had the rule been configured
like this, which alerts would it have raised on the events this tenant has stored, and how does
that differ from the rule as shipped? It writes no alert and changes no rule or threshold; the
rule itself only changes through a code change that bumps its version.

What the result can and cannot say:
* Both sides are computed from the same stored events, so the comparison is like for like. It is
  not a comparison with the alert list, which also reflects suppressions and earlier rule versions.
* Alerts the candidate would add were never raised, so nobody has judged them. Only alerts the
  shipped rule raised carry analyst judgements, and those are not a random sample.
* Events that were never imported, or were deleted, are not replayed.
* An episode cut by the chosen interval is evaluated on the part inside it.
"""
from datetime import datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows
from packages.detection import rules as R
from packages.detection.evaluation import DISPOSITIONS, MIN_LABELS, wilson

REPLAY_VERSION = "rule-replay-1.0"
MAX_EVENTS = 200_000
SAMPLE = 20
REPLAYABLE = (R.AUTH_BURST.id,)
CAVEATS = [
    "Nothing was changed: no alert was written and the rule and its threshold are as before.",
    "Alerts the candidate would add have never been judged, so their quality is unknown.",
    "Judgements exist only for alerts the shipped rule raised, and analysts chose which to judge.",
    f"Fewer than {MIN_LABELS} judged alerts is too few to act on.",
    "Only stored events are replayed; an episode cut by the interval is evaluated on the part inside it.",
    "Suppressions are not replayed: both sides count what the rule would raise, not what was shown.",
]


class ReplayTooLarge(ValueError):
    """More events match than one replay may read; the caller must narrow the interval."""


def _overlaps(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return a["start"] <= b["end"] and b["start"] <= a["end"]


def _severity(peak: int, high: int) -> str:
    return "high" if peak >= high else "medium"


def _side(version: str | None, threshold: int, window: int, high: int, episodes: list[dict[str, Any]]) -> dict[str, Any]:
    sev = [_severity(e["peak"], high) for e in episodes]
    return {"rule_version": version, "threshold": threshold, "window_seconds": window, "high_threshold": high,
            "alerts": len(episodes), "by_severity": {s: sev.count(s) for s in ("medium", "high")}}


def _sample(episodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(episodes, key=lambda e: (-e["peak"], e["start"], e["asset_id"]))[:SAMPLE]
    return [{"asset_id": e["asset_id"], "start": e["start"].isoformat(), "end": e["end"].isoformat(),
             "peak": e["peak"], "events": len(e["events"]), "judgement": e.get("judgement")} for e in ordered]


def _tally(episodes: list[dict[str, Any]]) -> dict[str, int]:
    got = [e.get("judgement") for e in episodes]
    return {**{d: got.count(d) for d in DISPOSITIONS}, "unjudged": got.count(None)}


def replay_auth_burst(conn: Connection, threshold: int, window_seconds: int | None = None,
                      high_threshold: int | None = None, since: datetime | None = None,
                      until: datetime | None = None, max_events: int = MAX_EVENTS) -> dict[str, Any]:
    cur_window = R.AUTH_BURST.window_seconds or 600
    window = window_seconds or cur_window
    high = high_threshold if high_threshold is not None else max(R.AUTH_BURST_HIGH, threshold + 1)
    if high <= threshold:
        raise ValueError("high_threshold must be greater than threshold")
    evs = rows(conn, """SELECT id, asset_id, observed_at, event_class, outcome FROM events
                        WHERE event_class = 'authentication' AND outcome = 'failure'
                          AND (CAST(:s AS timestamptz) IS NULL OR observed_at >= :s)
                          AND (CAST(:u AS timestamptz) IS NULL OR observed_at < :u)
                        ORDER BY asset_id, observed_at LIMIT :n""", s=since, u=until, n=max_events + 1)
    if len(evs) > max_events:
        raise ReplayTooLarge(f"more than {max_events} events match; narrow the interval")
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for e in evs:
        by_asset.setdefault(str(e["asset_id"]), []).append(e)
    # Latest judgement of each alert the shipped rule raised, to attach to the episode it covers.
    judged: dict[str, list[dict[str, Any]]] = {}
    for a in rows(conn, """SELECT a.asset_id, a.window_start AS start, a.window_end AS "end", l.disposition
                           FROM alerts a JOIN LATERAL (SELECT disposition FROM alert_labels x WHERE x.alert_id = a.id
                                                       ORDER BY x.created_at DESC, x.id DESC LIMIT 1) l ON true
                           WHERE a.rule_id = :r AND a.rule_version = :v AND a.window_start IS NOT NULL
                           ORDER BY a.created_at, a.id""", r=R.AUTH_BURST.id, v=R.AUTH_BURST.version):
        judged.setdefault(str(a["asset_id"]), []).append(a)
    current: list[dict[str, Any]] = []
    candidate: list[dict[str, Any]] = []
    kept: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    new: list[dict[str, Any]] = []
    for asset_id, events in sorted(by_asset.items()):
        cur = [{**e, "asset_id": asset_id} for e in R.burst_episodes(events)]
        cand = [{**e, "asset_id": asset_id} for e in R.burst_episodes(events, threshold, window)]
        for e in cur:
            e["judgement"] = next((j["disposition"] for j in judged.get(asset_id, []) if _overlaps(e, j)), None)
            (kept if any(_overlaps(e, c) for c in cand) else dropped).append(e)
        new += [c for c in cand if not any(_overlaps(c, e) for e in cur)]
        current += cur
        candidate += cand
    kept_tally = _tally(kept)
    kept_judged = len(kept) - kept_tally["unjudged"]
    interval = wilson(kept_tally["true_positive"], kept_judged)
    times = [e["observed_at"] for e in evs]
    return {
        "replay_version": REPLAY_VERSION, "rule_id": R.AUTH_BURST.id, "changes_rule": False,
        "interval": {"since": since.isoformat() if since else None, "until": until.isoformat() if until else None,
                     "first_event": min(times).isoformat() if times else None,
                     "last_event": max(times).isoformat() if times else None},
        "events_replayed": len(evs), "assets_with_events": len(by_asset),
        "current": _side(R.AUTH_BURST.version, R.AUTH_BURST_THRESHOLD, cur_window, R.AUTH_BURST_HIGH, current),
        "candidate": _side(None, threshold, window, high, candidate),
        "difference": {"current_alerts_kept": len(kept), "current_alerts_dropped": len(dropped),
                       "new_alerts": len(new)},
        "judgements": {
            "kept": kept_tally, "dropped": _tally(dropped), "new": {"unjudged": len(new)},
            "kept_true_positive_share": round(kept_tally["true_positive"] / kept_judged, 4) if kept_judged else None,
            "kept_true_positive_share_interval_95": list(interval) if interval else None,
            "sufficient": kept_judged >= MIN_LABELS},
        "samples": {"dropped": _sample(dropped), "new": _sample(new)},
        "caveats": CAVEATS,
    }
