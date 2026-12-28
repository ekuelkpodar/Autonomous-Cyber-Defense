"""AI-01 as an alert: a source reported a result at a destination that was not approved at the time of the event.

Owner decision of 2026-12-29: AI-01 moves from shadow to alerting. The alert is written here, when the event is
stored, and nowhere else: the rule evaluation in ``rules.py`` stays read-only and uses the same ``judge``.

What the alert says and does not say:

* It relays a source's report. It does not show that anything was transferred, or what.
* An event is judged once, when it is stored, against the destination's recorded history at the event's own time.
  A destination approved or revoked later changes nothing about an event already judged.
* What cannot be decided raises nothing: a workload or destination that is not on record, or a destination first
  recorded after the event. The rule evaluation lists those as insufficient evidence.
"""
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection

from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows, scalar
from packages.core.hashing import sha256_json

RULE_ID = "ai-01-destination-outside-policy"
RULE_VERSION = "3"            # the revision of AI-01 in rules.py
SEVERITY = "medium"
TITLE = "A source reported an AI workload's result at a destination that was not approved at the time"
EVENTS_KEPT = 50              # event references kept on one alert
NOT_SHOWN = ("That anything was transferred, or what. This is one source's report of a result; the destination's state is "
             "this platform's own record at the event's time.")


def judge(agent_known: bool, destination_known: bool, history: list[dict[str, Any]], at: datetime) -> tuple[str, str]:
    """One reported result against the destination record as it stood at ``at``. ``history`` is the destination's
    revisions in order of ``effective_from``. Returns ("candidate", status at the time), ("in_policy", "approved") or
    ("insufficient", why)."""
    if not agent_known:
        return "insufficient", "workload_not_on_record"
    if not destination_known:
        return "insufficient", "destination_not_on_record"
    stood = [h for h in history if h["effective_from"] <= at]
    if not stood:
        return "insufficient", "destination_recorded_after_event"
    status = stood[-1]["status"]
    return ("in_policy", status) if status == "approved" else ("candidate", status)


def raise_alerts(conn: Connection, tenant_id: str, stored: list[dict[str, Any]]) -> int:
    """Write or extend the alerts for the events just stored. ``stored`` holds, for each accepted
    ``tool.result_observed`` event that names an agent and a destination: source_id, event_id, agent_ref,
    destination_ref, run_ref, occurred_at. Returns the number of alerts created. One alert per agent, destination and
    UTC day of the event; one audit entry per alert created."""
    if not stored:
        return 0
    agents = {a["external_id"]: a for a in rows(conn, "SELECT external_id, asset_id FROM ai_agents WHERE external_id = ANY(:r)",
                                                r=sorted({e["agent_ref"] for e in stored}))}
    wanted = sorted({e["destination_ref"] for e in stored})
    known = {d["external_id"] for d in rows(conn, "SELECT external_id FROM ai_destinations WHERE external_id = ANY(:r)", r=wanted)}
    history: dict[str, list[dict[str, Any]]] = {}
    for h in rows(conn, """SELECT external_id, status, effective_from FROM ai_destination_revisions WHERE external_id = ANY(:r)
                           ORDER BY external_id, effective_from, id""", r=wanted):
        history.setdefault(h["external_id"], []).append(h)
    groups: dict[tuple[str, str, str], list[tuple[dict[str, Any], str]]] = {}
    for e in stored:
        verdict, status = judge(e["agent_ref"] in agents, e["destination_ref"] in known, history.get(e["destination_ref"], []), e["occurred_at"])
        if verdict == "candidate":
            day = e["occurred_at"].astimezone(UTC).date().isoformat()
            groups.setdefault((e["agent_ref"], e["destination_ref"], day), []).append((e, status))
    created = 0
    for (agent_ref, dest, day), found in sorted(groups.items()):       # a fixed order, so two imports lock alert rows alike
        created += _write(conn, tenant_id, agents[agent_ref], agent_ref, dest, day, found)
    return created


def _write(conn: Connection, tenant_id: str, agent: dict[str, Any], agent_ref: str, dest: str, day: str,
           found: list[tuple[dict[str, Any], str]]) -> int:
    key = sha256_json({"rule": RULE_ID, "agent": agent_ref, "destination": dest, "day": day})
    refs = [{"source_id": e["source_id"], "event_id": e["event_id"]} for e, _ in found]
    times = [e["occurred_at"] for e, _ in found]
    statuses = sorted({s for _, s in found})
    existing = one(conn, "SELECT id, evidence, window_start, window_end FROM alerts WHERE dedup_key = :k", k=key)
    if existing:
        old = existing["evidence"]
        merged = [*old.get("events", []), *[r for r in refs if r not in old.get("events", [])]]
        evidence = {**old, "events": merged[-EVENTS_KEPT:], "events_reported": old.get("events_reported", 0) + len(refs),
                    "status_at_the_time": sorted({*old.get("status_at_the_time", []), *statuses})}
        execute(conn, """UPDATE alerts SET evidence = CAST(:e AS jsonb), window_start = LEAST(window_start, :a),
                           window_end = GREATEST(window_end, :b), updated_at = now(), version = version + 1 WHERE id = :i""",
                e=jdump(evidence), a=min(times), b=max(times), i=existing["id"])
        return 0
    evidence = {"decision_ids": [], "events": refs[-EVENTS_KEPT:], "events_reported": len(refs), "agent_ref": agent_ref,
                "destination_ref": dest, "day_utc": day, "status_at_the_time": statuses,
                "run_refs": sorted({e["run_ref"] for e, _ in found if e["run_ref"]})[:EVENTS_KEPT],
                "what_happened": "reported by a source; relayed as reported", "not_shown_by_this_alert": NOT_SHOWN}
    reasons = [f"A source reported a result of this workload at destination {dest}, which was {' / '.join(statuses)} "
               "in this platform's destination record at the time of the event.",
               "Judged once, when the event was stored, from the destination's recorded history. A later change to the "
               "destination does not change this alert."]
    alert_id = scalar(conn, """INSERT INTO alerts (tenant_id, rule_id, rule_version, dedup_key, severity, asset_id, title, reasons,
                                 evidence, window_start, window_end, provenance)
                               VALUES (:t, :r, :v, :k, :s, :a, :ti, CAST(:re AS jsonb), CAST(:ev AS jsonb), :ws, :we, CAST(:p AS jsonb))
                               ON CONFLICT (tenant_id, dedup_key) DO NOTHING RETURNING id""",
                      t=tenant_id, r=RULE_ID, v=RULE_VERSION, k=key, s=SEVERITY, a=agent["asset_id"], ti=TITLE, re=jdump(reasons),
                      ev=jdump(evidence), ws=min(times), we=max(times),
                      p=jdump({"rule": f"{RULE_ID}@{RULE_VERSION}", "source": "ai_event", "inferred": False}))
    if alert_id is None:      # another import raised the same alert in this moment (it has committed by now): add to it
        return _write(conn, tenant_id, agent, agent_ref, dest, day, found)
    audit(conn, tenant_id=tenant_id, actor_id=None, action="alert.created", object_type="alert", object_id=str(alert_id),
          reason=f"rule {RULE_ID}@{RULE_VERSION}", evidence_refs=[r["event_id"] for r in refs][:EVENTS_KEPT])
    return 1
