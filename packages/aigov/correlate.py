"""Records related to one AI alert, for a person assembling a case. Read-only.

Two strengths of join are kept apart. ``exact`` means the records name the same request or the same run.
``inferred`` means only that they concern the same agent or asset close in time; that is a lead, not a link.
Nothing is grouped, merged or added to an incident here: a person does that on the incident page.
"""
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import Connection

from packages.aigov import service
from packages.core.db import one, rows

NEAR = timedelta(hours=1)
LIMIT = 100
NAMED = 50


def _uuid(value: Any) -> str | None:
    try:
        return str(UUID(str(value)))
    except ValueError:
        return None


def related(conn: Connection, alert_id: str) -> dict[str, Any] | None:
    if _uuid(alert_id) is None:
        return None
    alert = one(conn, """SELECT a.id, a.rule_id, a.title, a.severity, a.asset_id, a.evidence, a.created_at,
                                (SELECT ia.incident_id FROM incident_alerts ia WHERE ia.alert_id = a.id LIMIT 1) AS incident_id
                         FROM alerts a WHERE a.id = CAST(:i AS uuid) AND a.rule_id LIKE 'ai-%'""", i=_uuid(alert_id))
    if alert is None:
        return None
    stated = list(alert["evidence"].get("decision_ids", []))
    named = [u for u in (_uuid(x) for x in stated) if u]
    ids = named[:NAMED]
    # Every list below is cut at a limit. A list that was cut is named here with its limit, so the oldest hundred are
    # never read as all there is.
    cut = [f"decisions named by the alert (first {NAMED})"] if len(named) > NAMED else []
    if len(named) < len(stated):
        cut.append(f"decisions named by the alert ({len(stated) - len(named)} named by something that is not an id)")

    def capped(found: list[dict[str, Any]], what: str) -> list[dict[str, Any]]:
        if len(found) > LIMIT:
            cut.append(f"{what} (first {LIMIT})")
        return found[:LIMIT]

    own = rows(conn, """SELECT id, request_id, run_ref, agent_ref, action, resource_ref, destination_ref, outcome, reason_codes->>0 AS reason,
                               mode, decided_at, policy_version FROM ai_decisions
                        WHERE id = ANY(CAST(:ids AS uuid[])) ORDER BY decided_at, id""", ids=ids)
    if len(own) < len(set(ids)):
        cut.append(f"decisions named by the alert ({len(set(ids)) - len(own)} named and not found)")
    requests = sorted({d["request_id"] for d in own})
    # An alert raised from imported events (AI-01) names no decision. It names its agent and the runs of its events,
    # so the records of those runs are found the same way.
    ev = alert["evidence"]
    from_events = [r for r in ev.get("run_refs", []) if isinstance(r, str)][:NAMED] if ev.get("events") else []
    runs = sorted({d["run_ref"] for d in own if d["run_ref"]} | set(from_events))
    agents = sorted({d["agent_ref"] for d in own} | ({ev["agent_ref"]} if ev.get("events") and isinstance(ev.get("agent_ref"), str) else set()))
    items: list[dict[str, Any]] = []
    # A run id is whatever the runtime reported. A decision of the same run is joined as exact only for the alert's own
    # agents: another agent that reported the same run id is not the same run. The same holds for an event that names an
    # agent; an event that names none is kept. The unresolved items of a run come from the run's own view, by run id.

    def add(kind: str, join: str, strength: str, at: Any, ref: str, text: str, **more: Any) -> None:
        items.append({"kind": kind, "join": join, "strength": strength, "at": at, "ref": ref, "text": text, **more})

    for d in own:
        add("decision", "named_by_the_alert", "exact", d["decided_at"], str(d["id"]),
            f"{service.WORDING[(d['mode'], d['outcome'])]}: {d['action']} ({d['reason']}), policy {d['policy_version']}", request_id=d["request_id"])
    for e in capped(rows(conn, """SELECT event_id, event_type, occurred_at, request_id, run_ref, source_id FROM ai_events
                           WHERE request_id = ANY(:r) ORDER BY occurred_at, event_id LIMIT :n""", r=requests, n=LIMIT + 1),
                    "events of the same request"):
        add("event", "same_request", "exact", e["occurred_at"], e["event_id"], f"{e['event_type']}, as reported by {e['source_id']}",
            request_id=e["request_id"])
    for d in capped(rows(conn, """SELECT id, request_id, action, outcome, reason_codes->>0 AS reason, mode, decided_at FROM ai_decisions
                           WHERE run_ref = ANY(:runs) AND agent_ref = ANY(:a) AND NOT (id = ANY(CAST(:ids AS uuid[])))
                           ORDER BY decided_at, id LIMIT :n""",
                  runs=runs, a=agents, ids=ids, n=LIMIT + 1), "decisions of the same run"):
        add("decision", "same_run", "exact", d["decided_at"], str(d["id"]),
            f"{service.WORDING[(d['mode'], d['outcome'])]}: {d['action']} ({d['reason']})", request_id=d["request_id"],
            counterevidence=d["outcome"] == "ALLOW")
    for e in capped(rows(conn, """SELECT event_id, event_type, occurred_at, request_id, source_id FROM ai_events
                           WHERE run_ref = ANY(:runs) AND (agent_ref IS NULL OR agent_ref = ANY(:a))
                             AND (request_id IS NULL OR NOT (request_id = ANY(:r)))
                           ORDER BY occurred_at, event_id LIMIT :n""",
                  runs=runs, a=agents, r=requests, n=LIMIT + 1), "events of the same run"):
        add("event", "same_run", "exact", e["occurred_at"], e["event_id"], f"{e['event_type']}, as reported by {e['source_id']}",
            request_id=e["request_id"])
    if own:
        lo, hi = own[0]["decided_at"] - NEAR, own[-1]["decided_at"] + NEAR
        for d in capped(rows(conn, """SELECT id, request_id, run_ref, action, outcome, reason_codes->>0 AS reason, mode, decided_at FROM ai_decisions
                               WHERE agent_ref = ANY(:a) AND decided_at BETWEEN :lo AND :hi AND outcome = 'DENY'
                                 AND (run_ref IS NULL OR NOT (run_ref = ANY(:runs))) AND NOT (id = ANY(CAST(:ids AS uuid[])))
                               ORDER BY decided_at, id LIMIT :n""", a=agents, lo=lo, hi=hi, runs=runs, ids=ids, n=LIMIT + 1),
                        "denied decisions of the same agent within an hour"):
            add("decision", "same_agent_within_an_hour", "inferred", d["decided_at"], str(d["id"]),
                f"{service.WORDING[(d['mode'], d['outcome'])]}: {d['action']} ({d['reason']}) in run {d['run_ref'] or 'not reported'}",
                request_id=d["request_id"])
        for a in capped(rows(conn, """SELECT id, rule_id, title, created_at FROM alerts
                               WHERE asset_id = :asset AND id <> :me AND created_at BETWEEN :lo AND :hi ORDER BY created_at, id LIMIT :n""",
                      asset=alert["asset_id"], me=alert["id"], lo=alert["created_at"] - NEAR, hi=alert["created_at"] + NEAR, n=LIMIT + 1),
                        "alerts on the same asset within an hour"):
            add("alert", "same_asset_within_an_hour", "inferred", a["created_at"], str(a["id"]), f"{a['rule_id']}: {a['title']}")
    gaps = []
    for run in runs:
        view = service.run_view(conn, run)
        gaps += [{"run": run, **g} for g in (view["gaps"] if view else [])]
        if view and view.get("truncated"):
            cut.append(f"records of run {run} read for its unresolved items (the run's view is cut at its own limit)")
    items.sort(key=lambda i: (i["strength"] != "exact", i["at"]))
    return {"alert": {k: alert[k] for k in ("id", "rule_id", "title", "severity", "incident_id")}, "runs": runs, "requests": requests,
            "related": items, "complete": None if cut else True, "cut_short": cut, "limit": LIMIT,
            "counterevidence": [i for i in items if i.get("counterevidence")], "gaps": gaps,
            "note": "Exact: the records name the same request or run. Inferred: same agent or asset within an hour, a lead and not a link. "
                    "Unresolved items are those of the run id as a whole. Nothing here is added to an incident; a person decides that."}
