"""Rolling baselines for an agent's daily counts: requests decided, denials and reported tokens.

Interpretable on purpose: the usual range of a count is the median of the earlier days plus three robust spreads
(1.4826 x the median absolute deviation, with a floor so that a perfectly flat history still has a range). Every
answer shows the numbers it came from.

Read-only. A value above its usual range is a prompt for a person to look, not an alert, not a risk score and not
evidence of misuse; nothing here feeds a rule, a score or a plan. With too little history the answer is
``insufficient_history``, never ``within_usual_range``.
"""
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any

from sqlalchemy import Connection

from packages.core.db import rows

BASELINE_VERSION = "ai-baseline-2026.12.1"
MIN_HISTORY_DAYS = 7
MAX_DAYS = 30
SPREADS = 3.0
METRICS = {"decisions": "Requests decided", "denied": "Requests denied", "tokens": "Tokens, as reported by collectors"}

_DECISIONS = """SELECT agent_ref, (decided_at AT TIME ZONE 'UTC')::date AS day, count(*) AS decisions,
                       count(*) FILTER (WHERE outcome = 'DENY') AS denied
                FROM ai_decisions WHERE decided_at >= :a AND decided_at < :b GROUP BY 1, 2 ORDER BY 1, 2 LIMIT :n"""
_TOKENS = """SELECT agent_ref, (occurred_at AT TIME ZONE 'UTC')::date AS day, sum((body->>'tokens')::bigint) AS tokens
             FROM ai_events WHERE occurred_at >= :a AND occurred_at < :b AND event_type = 'usage.recorded' AND agent_ref IS NOT NULL
             GROUP BY 1, 2 ORDER BY 1, 2 LIMIT :n"""
# The first event and the first decision of each agent are read by stepping through an index, one probe per agent:
# grouping every stored event took over a second at a million events, and grouping every decision 0.7 s at a million.
_FIRST = """WITH RECURSIVE s AS (
              (SELECT agent_ref, occurred_at FROM ai_events WHERE agent_ref IS NOT NULL ORDER BY agent_ref, occurred_at LIMIT 1)
              UNION ALL
              SELECT n.agent_ref, n.occurred_at FROM s CROSS JOIN LATERAL (
                SELECT e.agent_ref, e.occurred_at FROM ai_events e WHERE e.agent_ref IS NOT NULL AND e.agent_ref > s.agent_ref
                ORDER BY e.agent_ref, e.occurred_at LIMIT 1) n)
            , d AS (
              (SELECT agent_ref, decided_at FROM ai_decisions ORDER BY agent_ref, decided_at LIMIT 1)
              UNION ALL
              SELECT n.agent_ref, n.decided_at FROM d CROSS JOIN LATERAL (
                SELECT x.agent_ref, x.decided_at FROM ai_decisions x WHERE x.agent_ref > d.agent_ref
                ORDER BY x.agent_ref, x.decided_at LIMIT 1) n)
            SELECT agent_ref, min(day) AS first FROM (
              SELECT agent_ref, (decided_at AT TIME ZONE 'UTC')::date AS day FROM (SELECT agent_ref, decided_at FROM d LIMIT 5001) g
              UNION ALL
              SELECT agent_ref, (occurred_at AT TIME ZONE 'UTC')::date FROM (SELECT agent_ref, occurred_at FROM s LIMIT 5001) f) x
            GROUP BY 1 ORDER BY 1 LIMIT :n"""
_REASONS = """SELECT agent_ref, reason_codes->>0 AS reason, count(*) AS n FROM ai_decisions
              WHERE decided_at >= :a AND decided_at < :b AND outcome = 'DENY' GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2 LIMIT 2000"""
_ACTIONS = """SELECT agent_ref, action, count(*) AS n FROM ai_decisions
              WHERE decided_at >= :a AND decided_at < :b GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2 LIMIT 2000"""


def assess(history: list[float], value: float) -> dict[str, Any]:
    """One value against the earlier days. Pure. ``history`` holds one number per earlier day, zeros included."""
    if len(history) < MIN_HISTORY_DAYS:
        return {"state": "insufficient_history", "history_days": len(history), "needed_days": MIN_HISTORY_DAYS, "value": value}
    mid = median(history)
    mad = median(abs(x - mid) for x in history)
    spread = max(1.4826 * mad, 1.0, 0.1 * mid)                  # the floor keeps a flat history from flagging one extra call
    upper = mid + SPREADS * spread
    return {"state": "above_usual_range" if value > upper else "within_usual_range", "value": value, "median": mid,
            "spread": round(spread, 2), "upper": round(upper, 2), "history_days": len(history), "flat_history": mad == 0}


AGENT_DAYS = 20_000      # (agent, day) counts read per source; beyond it the answer says the read was cut
FIRST_SEEN = 5_000       # agents whose first day on record is read
AGENTS_SHOWN = 200       # agents in one answer unless the caller asks for more
AGENTS_MAX = 5_000


def view(conn: Connection, days: int = 14, day: date | None = None, now: datetime | None = None, limit: int = AGENTS_SHOWN,
         above_only: bool = False) -> dict[str, Any]:
    """Each agent's counts on ``day`` (default: today, UTC) against its own earlier days in the window."""
    now = now or datetime.now(UTC)
    day = day or now.date()
    days = max(MIN_HISTORY_DAYS, min(days, MAX_DAYS))
    start = day - timedelta(days=days)
    a = datetime(start.year, start.month, start.day, tzinfo=UTC)
    d0 = datetime(day.year, day.month, day.day, tzinfo=UTC)
    b = d0 + timedelta(days=1)
    series: dict[str, dict[date, dict[str, float]]] = {}
    # One row more than the cap is read, so that a cut is known. A cut source is ordered by agent: its last agent may
    # have lost days and is left out, as every agent after it is. The answer then says it is not complete.
    decided, tokens = rows(conn, _DECISIONS, a=a, b=b, n=AGENT_DAYS + 1), rows(conn, _TOKENS, a=a, b=b, n=AGENT_DAYS + 1)
    days_cut = len(decided) > AGENT_DAYS or len(tokens) > AGENT_DAYS
    whole = [got if len(got) <= AGENT_DAYS else [r for r in got if r["agent_ref"] < got[-1]["agent_ref"]] for got in (decided, tokens)]
    if days_cut:                                        # both sources up to the same agent, or one would be read as zeros
        last = min(got[-1]["agent_ref"] for got in whole if got)
        whole = [[r for r in got if r["agent_ref"] <= last] for got in whole]
    for r in whole[0]:
        series.setdefault(r["agent_ref"], {}).setdefault(r["day"], {}).update(decisions=r["decisions"], denied=r["denied"])
    for r in whole[1]:
        series.setdefault(r["agent_ref"], {}).setdefault(r["day"], {})["tokens"] = float(r["tokens"] or 0)
    first_rows = rows(conn, _FIRST, n=FIRST_SEEN + 1)
    first_cut = len(first_rows) > FIRST_SEEN
    first = {r["agent_ref"]: r["first"] for r in first_rows[:FIRST_SEEN]}
    why: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for r in rows(conn, _REASONS, a=d0, b=b):
        why.setdefault(r["agent_ref"], {}).setdefault("denied", []).append({"reason": r["reason"], "count": r["n"]})
    for r in rows(conn, _ACTIONS, a=d0, b=b):
        why.setdefault(r["agent_ref"], {}).setdefault("decisions", []).append({"action": r["action"], "count": r["n"]})
    agents = []
    for agent in sorted(series):
        # A day counts as history only from the first day the agent was seen at all: before that it is not a zero.
        # An agent whose first day was not read (beyond the cap) gets no history at all: days that may lie before
        # its first record must not be counted as zeros, so its counts are "not enough history", never "above".
        since = day if first_cut and agent not in first else max(start, first.get(agent, start))
        earlier = [since + timedelta(days=i) for i in range((day - since).days)]
        metrics = []
        for m, label in METRICS.items():
            hist = [float(series[agent].get(d, {}).get(m, 0)) for d in earlier]
            out = assess(hist, float(series[agent].get(day, {}).get(m, 0)))
            metrics.append({"metric": m, "label": label, **out, "history": hist, "contributing": why.get(agent, {}).get(m, [])[:5]})
        agents.append({"agent_ref": agent, "first_seen": since if agent in first else None, "metrics": metrics})
    # Every agent with a record is assessed; the answer holds the first ``limit`` by name, or only those with a count above
    # its usual range when asked. The totals are of all assessed agents, so a cut list is never read as the whole.
    above = [a for a in agents if any(m["state"] == "above_usual_range" for m in a["metrics"])]
    chosen = above if above_only else agents
    limit = max(1, min(limit, AGENTS_MAX))
    return {"baseline_version": BASELINE_VERSION, "day": day, "partial_day": day == now.date(), "window_days": days,
            "min_history_days": MIN_HISTORY_DAYS, "agents": chosen[:limit], "agents_total": len(agents), "agents_above_usual_range": len(above),
            "above_only": above_only, "shown_limit": limit, "complete": None if days_cut or first_cut else len(chosen) <= limit,
            "read_limits": {"agent_days": AGENT_DAYS, "agent_days_reached": days_cut,
                            "first_seen_agents": FIRST_SEEN, "first_seen_reached": first_cut},
            "method": f"Usual range = median of the earlier days + {SPREADS:g} x max(1.4826 x median absolute deviation, 1, 10% of the median).",
            "note": "Read-only. Above the usual range means: look. It is not an alert, a risk score or evidence of misuse. "
                    "Weekday and seasonal patterns are not modelled; an agent is compared only with itself. Days are UTC."}
