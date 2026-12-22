"""Command-center summary for AI activity: counts with their denominators, source freshness, and what needs a person.

Read-only. Every number is a count of stored rows and names the view that lists those rows. Decisions are counted
over a fixed recent window and up to a cap, and the answer says so when the cap was reached. Nothing here is a
score, and an item under "needs attention" is a stored state (pending, stale, unapproved), not an inference.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.aigov import service
from packages.core.db import one, rows, scalar

OVERVIEW_VERSION = "ai-overview-1.0"
WINDOW = timedelta(days=7)
DECISION_CAP = 10000
WORDING = {("ALLOW", "SHADOW"): "would allow", ("DENY", "SHADOW"): "would deny", ("REQUIRE_REVIEW", "SHADOW"): "would ask for review",
           ("ALLOW", "LOCAL_ENFORCE"): "allowed locally", ("DENY", "LOCAL_ENFORCE"): "denied locally",
           ("REQUIRE_REVIEW", "LOCAL_ENFORCE"): "held for review locally"}


def overview(conn: Connection, mode: str, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    since = now - WINDOW
    agents = one(conn, """SELECT count(*) AS total, count(*) FILTER (WHERE approval_state = 'approved' AND status = 'active') AS usable,
                            count(*) FILTER (WHERE approval_state <> 'approved') AS not_approved,
                            count(*) FILTER (WHERE last_seen_at IS NULL) AS never_reported,
                            count(*) FILTER (WHERE data_label = 'synthetic') AS synthetic FROM ai_agents""") or {}
    grants = one(conn, """SELECT count(*) AS total, count(*) FILTER (WHERE revoked_at IS NOT NULL) AS revoked,
                            count(*) FILTER (WHERE revoked_at IS NULL AND expires_at <= :now) AS expired,
                            count(*) FILTER (WHERE revoked_at IS NULL AND starts_at <= :now AND expires_at > :now) AS in_force
                          FROM ai_delegations""", now=now) or {}
    decided = rows(conn, """SELECT outcome, mode, count(*) AS n FROM (
                              SELECT outcome, mode FROM ai_decisions WHERE created_at >= :s ORDER BY created_at DESC, id DESC LIMIT :cap
                            ) d GROUP BY outcome, mode ORDER BY outcome, mode""", s=since, cap=DECISION_CAP)
    counted = sum(d["n"] for d in decided)
    # Whether one more exists is asked separately, so the groups add up to the number counted.
    beyond = bool(scalar(conn, "SELECT 1 FROM ai_decisions WHERE created_at >= :s ORDER BY created_at DESC, id DESC OFFSET :cap LIMIT 1",
                         s=since, cap=DECISION_CAP))
    reviews = one(conn, """SELECT count(*) FILTER (WHERE status = 'pending' AND expires_at > :now) AS pending,
                             count(*) FILTER (WHERE status = 'pending' AND expires_at <= :now) AS expired, count(*) AS total
                           FROM ai_reviews""", now=now) or {}
    memory = one(conn, "SELECT count(*) FILTER (WHERE status = 'proposed') AS proposed, count(*) AS total FROM ai_memory_revisions") or {}
    comps = one(conn, "SELECT count(*) FILTER (WHERE approval_state = 'pending') AS pending, count(*) AS total FROM ai_components") or {}
    cov = service.coverage(conn, now)
    stale = [s["source_id"] for s in cov["sources"] if s["state"] != "reporting"]

    attention: list[dict[str, Any]] = []

    def need(count: int, text: str, view: str, why: str) -> None:
        if count:
            attention.append({"count": count, "what": text, "view": view, "why": why})

    need(reviews.get("pending", 0), "requests waiting for a second person", "response", "A held request stays undecided until someone reviews it.")
    need(memory.get("proposed", 0), "memory writes waiting for approval", "governance", "A proposed memory entry is not readable until approved.")
    need(comps.get("pending", 0), "AI component versions without an approval", "governance", "An approval is pinned to one version and digest.")
    need(agents.get("not_approved", 0), "agents in the inventory that are not approved", "inventory", "A request from such an agent is denied.")
    need(len(stale), "collectors that are stale or never sent a heartbeat", "cloud", "A quiet source is a gap, not a clean result.")
    need(cov["quarantined_ai_events"], "AI events set aside as unreadable or conflicting", "cloud", "They are not part of any count here.")
    if not cov["sources"]:
        attention.append({"count": None, "what": "No collector has sent an event", "view": "cloud",
                          "why": "Nothing can be said about what agents did; only declared records and local decisions exist."})

    return {
        "version": OVERVIEW_VERSION, "as_of": now, "mode": mode,
        "counts": {
            "agents": {"usable": agents.get("usable", 0), "of": agents.get("total", 0), "never_reported": agents.get("never_reported", 0),
                       "synthetic": agents.get("synthetic", 0), "view": "inventory"},
            # "in force" here is by the delegation's own dates and revocation; one whose parent is revoked or expired is
            # still counted, although a decision would refuse it.
            "delegations": {"in_force": grants.get("in_force", 0), "in_force_means": "not revoked and inside its own dates",
                            "of": grants.get("total", 0), "revoked": grants.get("revoked", 0),
                            "expired": grants.get("expired", 0), "view": "identity"},
            "decisions": {"window_days": WINDOW.days, "counted": counted, "cap_reached": beyond,
                          "by_outcome": [{"outcome": d["outcome"], "mode": d["mode"], "count": d["n"],
                                          "wording": WORDING.get((d["outcome"], d["mode"]), "decided")} for d in decided],
                          "view": "queue"},
            "reviews": {"pending": reviews.get("pending", 0), "expired_unanswered": reviews.get("expired", 0), "of": reviews.get("total", 0),
                        "view": "response"},
            "collectors": {"reporting": len(cov["sources"]) - len(stale), "of": len(cov["sources"]), "view": "cloud"},
        },
        "sources": cov["sources"], "heartbeat_stale_after_minutes": cov["heartbeat_stale_after_minutes"],
        "needs_attention": attention,
        "not_shown": ["Cost: no cost field is stored. Tokens a collector reports are summed in the rules view only; no limit exists.",
                      "Cloud accounts: listings an operator imported are under Listings and are not counted here.",
                      "Activity outside the configured collectors."],
        "note": "Counts of stored records. A decision here is this service's answer to a proposed action; outside the local demo "
                "tool it prevents nothing. 'Would' wording is SHADOW mode; 'locally' is the demo tool only."
                + (f" Only the newest {DECISION_CAP} decisions of the last {WINDOW.days} days were counted." if counted > DECISION_CAP else ""),
    }
