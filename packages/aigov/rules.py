"""AI rules, evaluated read-only over stored records ("shadow").

Nothing here writes: no alert, no label, no rule parameter. AI-02 and AI-04 also raise alerts, but on the decision
path (``service._alert``); this module only re-derives them so that every rule can be replayed over one window.

Each rule states its guard. Where the guard cannot be satisfied the result is ``insufficient``, with the reason,
never a finding and never a clean result. Rules whose inputs this platform does not hold are listed as
``not_evaluated`` with what is missing. Every answer carries how many records were examined.
"""
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.aigov import observed
from packages.aigov.service import HEARTBEAT_STALE, source_heartbeats
from packages.core.db import rows, scalar

RULES_VERSION = "ai-rules-2026.12.5"   # .5: AI-01 is alerting (revision 3); its alert is written at event intake, not here
MAX_WINDOW = timedelta(days=7)
MAX_ROWS = 2000                       # per source query; above it the rule reports that it was cut
LAG_ALLOWANCE = timedelta(minutes=10)  # an observed result may arrive before its decision is recorded
OPEN_RUN_QUIET = timedelta(hours=1)


@dataclass(frozen=True)
class Rule:
    id: str
    revision: int
    title: str
    status: str               # alerting | shadow | not_evaluated
    inputs: tuple[str, ...]
    window: str
    dedup: str
    severity: str
    guard: str
    false_positives: str
    triage: str
    missing: str | None = None
    owner: str = "unassigned"


def _r(id: str, title: str, status: str, inputs: tuple[str, ...], dedup: str, severity: str, guard: str, fp: str, triage: str,
       missing: str | None = None, revision: int = 1) -> Rule:
    return Rule(id, revision, title, status, inputs, "the requested window, at most 7 days", dedup, severity, guard, fp, triage, missing)


RULES: tuple[Rule, ...] = (
    _r("AI-01", "Observed AI workload destination outside policy effective at event time", "alerting",
       ("ai_events tool.result_observed", "ai_destination_revisions", "ai_agents"), "agent, destination", "medium",
       "Judged against the destination's state at the event's time, from its recorded history. Insufficient evidence when the workload "
       "or destination is not on record, or the destination was first recorded after the event. Alerting since the owner decision of "
       "2026-12-29: the alert is written when the event is stored (observed.py), once per agent, destination and UTC day; this "
       "evaluation writes nothing.",
       "A destination approved after the event; a sensor that mislabels the destination.",
       "Confirm the destination with the owner of the workload. Check the sensor's own record. Do not assume data was transferred.",
       revision=3),
    _r("AI-02", "Tool requested outside delegated task", "alerting", ("ai_decisions",), "agent, reason", "medium",
       "A denied attempt is not observed use: the finding says which of the two it is.",
       "A task that legitimately grew and whose delegation was not updated.",
       "Compare the request with the delegation. If the task changed, issue a new delegation; do not widen the old one silently."),
    _r("AI-03", "Revoked, stale or overbroad delegation", "shadow", ("ai_decisions", "ai_delegations", "ai_agents"), "delegation", "medium",
       "Time is resolved at the decision and inheritance along the chain. 'Overbroad' is not evaluated: no definition has been decided.",
       "A scheduled job retrying after a planned expiry.",
       "Check who still uses the delegation and whether its agent is still approved; revoke what should not be in force."),
    _r("AI-04", "Restricted data proposed for an unauthorized destination", "alerting", ("ai_decisions",), "agent, reason", "high",
       "Raised only from the tenant's own classification and destination records, never from text.",
       "A record classified more strictly than needed; a destination not yet registered.",
       "Open the decision, read the facts used, confirm classification and destination with their owners."),
    _r("AI-05", "Untrusted retrieval followed by a sensitive request in one run", "shadow",
       ("ai_events document.retrieved", "ai_events tool.requested", "ai_resources"), "run, document", "low",
       "Correlation in time within one run. It does not show that the document caused the request.",
       "Any run that reads outside documents and also works with restricted records by design.",
       "Read the run's timeline. Ask the workload's owner whether the request belongs to the task.", revision=2),
    _r("AI-06", "Unapproved manifest, model or tool revision", "shadow", ("ai_decisions", "ai_events", "ai_agents"), "agent, kind, reported value",
       "medium", "Approved change windows are not recorded on this platform, so none is checked; each finding says so.",
       "A planned upgrade registered after it went live.",
       "Compare with the change record held elsewhere. Register and approve the new version, or stop the workload's owner using it.", revision=2),
    _r("AI-07", "Memory revision without trusted provenance", "shadow", ("ai_memory_revisions", "ai_documents"), "memory entry, revision", "medium",
       "Only approved revisions count: a proposal or a rejected revision is not a committed change.",
       "A fact a person confirmed out of band but recorded as an agent's inference.",
       "Read the revision's sources. Revoke it or restore an earlier revision if the source cannot be confirmed."),
    _r("AI-08", "Retrieval inconsistent with source authorization", "shadow",
       ("ai_events document.retrieved", "ai_documents", "ai_retrieval_checks"), "agent, document", "medium",
       "A withheld check with no reported retrieval is a blocked read, not a finding. Insufficient evidence when the document is not on "
       "record or its access record changed after the event (document history is not kept).",
       "A document re-shared after the event; a collector that reports attempts as retrievals.",
       "Confirm with the document's owner whether the agent should have had access at the time.", revision=2),
    _r("AI-09", "Call limit exceeded", "shadow", ("ai_decisions", "ai_events usage.recorded"), "delegation", "low",
       "A budget denial is a refused request, not billed usage. Token and cost limits do not exist here; reported tokens are shown only.",
       "A legitimate burst on a budget set too low.",
       "Check the delegation's budget against the task. Raise it by issuing a new delegation if the work is expected."),
    _r("AI-10", "Observed tool result without a matching allow decision", "shadow", ("ai_events tool.result_observed", "ai_decisions"), "request",
       "medium", "Insufficient evidence inside the ingestion allowance or when the tenant records no decisions at all.",
       "A sensor that reports attempts as results; a tool that is not routed through the authorization service by design.",
       "Find out by which route the tool was reached. The two records are separate; neither shows that data was disclosed."),
    _r("AI-11", "Delegation cycle or chain beyond its documented bound", "shadow", ("ai_decisions", "ai_delegations"), "delegation", "medium",
       "A chain is compared with the bound its own root declares.",
       "A workflow whose documented bound was set too low.",
       "Review the chain with the delegator at its root."),
    _r("AI-12", "Unexpected provider usage by an identified workload", "shadow", ("ai_events provider_ref", "ai_agents"), "agent, provider", "low",
       "Matched by exact provider name against the registered one. An unidentified workload is insufficient evidence, not a finding.",
       "A provider renamed or reached through a reseller; inventory not updated after an approved change.",
       "Check the inventory's freshness first, then ask the workload's owner."),
    _r("AI-13", "Unusual permission changes plus sensitive activity", "not_evaluated", (), "n/a", "n/a", "n/a", "n/a", "n/a",
       "No identity-provider telemetry is imported."),
    _r("AI-14", "Reported impersonation paired with a sensitive business request", "not_evaluated", (), "n/a", "n/a", "n/a", "n/a", "n/a",
       "No impersonation reports are recorded."),
    _r("AI-15", "High-severity endpoint or identity incident linked to an AI workload", "not_evaluated", (), "n/a", "n/a", "n/a", "n/a", "n/a",
       "The sensor relay rule exists for assets, but no link from a relayed alert to an AI workload has been defined."),
    _r("AI-16", "Collector heartbeat stale or trace sequence incomplete", "shadow", ("ai_events", "ai_runs"), "source or run", "low",
       "A coverage finding. It is never a statement that nothing happened.",
       "A collector stopped on purpose; a long-running job.",
       "Check the collector. Until it reports again, treat the period as unobserved."),
)
BY_ID = {r.id: r for r in RULES}

_DECISIONS = """SELECT id, request_id, run_ref, agent_ref, tool_ref, tool_version, action, resource_ref, destination_ref, delegation_ref,
                       outcome, reason_codes->>0 AS reason, mode, decided_at, alert_id, facts
                FROM ai_decisions WHERE decided_at >= :a AND decided_at < :b ORDER BY decided_at, id LIMIT :n"""
_EVENTS = """SELECT id, source_id, event_id, event_type, occurred_at, ingested_at, run_ref, request_id, agent_ref, body
             FROM ai_events WHERE occurred_at >= :a AND occurred_at < :b ORDER BY occurred_at, event_id LIMIT :n"""

REASONS = {
    "AI-02": ("action_outside_delegation", "tool_outside_delegation", "task_outside_delegation"),
    "AI-03": ("delegation_revoked", "delegation_expired", "delegation_not_started"),
    "AI-04": ("restricted_data_to_unapproved_destination",),
    "AI-06": ("tool_unregistered", "tool_version_not_approved", "tool_manifest_changed", "model_version_changed"),
    "AI-09": ("budget_exhausted",),
    "AI-11": ("delegation_cycle", "delegation_chain_too_long"),
}


_AI01_UNSURE = {"workload_not_on_record": "The workload in this event is not in the AI inventory.",
                "destination_not_on_record": "Destination {dest} is not on record, so no policy applies to it.",
                "destination_recorded_after_event": "Destination {dest} was first recorded after this event; no policy for it stood at the time."}


def catalog() -> dict[str, Any]:
    return {"rules_version": RULES_VERSION, "rules": [asdict(r) for r in RULES],
            "note": "This evaluation writes nothing, for any rule. An alerting rule's alert is written where its record is stored: "
                    "with the decision (AI-02, AI-04) or when the event is imported (AI-01). Moving a rule to alerting needs "
                    "an owner decision."}


def _f(key: str, text: str, at: Any, kind: str, confidence: str, **refs: Any) -> dict[str, Any]:
    return {"dedup_key": key, "text": text, "at": at, "basis": kind, "confidence": confidence,
            "refs": {k: v for k, v in refs.items() if v is not None}}


def evaluate(conn: Connection, hours: int = 24, now: datetime | None = None) -> dict[str, Any]:
    """Every rule over one window. Read-only; findings are candidates for a person, not alerts."""
    now = now or datetime.now(UTC)
    start = now - min(timedelta(hours=max(1, hours)), MAX_WINDOW)
    decisions = rows(conn, _DECISIONS, a=start, b=now, n=MAX_ROWS)
    events = rows(conn, _EVENTS, a=start, b=now, n=MAX_ROWS)
    cut = len(decisions) >= MAX_ROWS or len(events) >= MAX_ROWS
    # The inventory is read by the names the window's events use, as the alerting path does (observed.py). Reading "the
    # first 5,000 agents" instead made every agent beyond them look absent from the inventory in a larger tenant.
    named = lambda key: sorted({e["body"][key] for e in events if isinstance(e["body"].get(key), str)})  # noqa: E731
    agent_refs = sorted({e["agent_ref"] for e in events if e["agent_ref"]})
    dest_refs = named("destination_ref")
    agents = {a["external_id"]: a for a in rows(conn, """SELECT id, external_id, status, approval_state, model_version, model_provider, updated_at
                                                         FROM ai_agents WHERE external_id = ANY(:r)""", r=agent_refs)} if agent_refs else {}
    dests = {d["external_id"] for d in rows(conn, "SELECT external_id FROM ai_destinations WHERE external_id = ANY(:r)",
                                            r=dest_refs)} if dest_refs else set()
    history: dict[str, list[dict[str, Any]]] = {}
    for h in rows(conn, """SELECT external_id, status, effective_from FROM ai_destination_revisions WHERE external_id = ANY(:r)
                           ORDER BY external_id, effective_from""", r=dest_refs) if dest_refs else []:
        history.setdefault(h["external_id"], []).append(h)
    res_refs = named("resource_ref")
    restricted = {r["external_id"] for r in rows(conn, """SELECT external_id FROM ai_resources
                                                          WHERE classification = 'restricted' AND external_id = ANY(:r)""",
                                                 r=res_refs)} if res_refs else set()
    any_decision = bool(scalar(conn, "SELECT 1 FROM ai_decisions LIMIT 1"))
    found: dict[str, list[dict[str, Any]]] = {r.id: [] for r in RULES}
    unsure: dict[str, list[dict[str, Any]]] = {r.id: [] for r in RULES}
    examined: dict[str, int] = dict.fromkeys(found, 0)

    # Rules read from recorded decisions: a denied attempt, said as such.
    for d in decisions:
        for rid, reasons in REASONS.items():
            if d["outcome"] == "DENY" and d["reason"] in reasons:
                found[rid].append(_f(f"{rid}:{d['agent_ref']}:{d['reason']}:{d['delegation_ref'] or d['tool_ref']}",
                                     f"Request {d['request_id']} was refused ({d['reason']}). A refused attempt, not observed use.",
                                     d["decided_at"], "denied_attempt", "high", decision_id=str(d["id"]), run=d["run_ref"],
                                     alert_id=str(d["alert_id"]) if d["alert_id"] else None))
    for rid in REASONS:
        examined[rid] = len(decisions)

    # AI-03, second part: a delegation still in force whose agent is no longer active and approved.
    stale = rows(conn, """SELECT d.external_id, g.external_id AS agent_ref, g.status, g.approval_state FROM ai_delegations d
                          JOIN ai_agents g ON g.id = d.agent_id
                          WHERE d.revoked_at IS NULL AND d.expires_at > :now AND d.starts_at <= :now
                            AND (g.status <> 'active' OR g.approval_state <> 'approved') ORDER BY d.external_id LIMIT :n""", now=now, n=MAX_ROWS)
    examined["AI-03"] += scalar(conn, "SELECT count(*) FROM ai_delegations") or 0
    for s in stale:
        found["AI-03"].append(_f(f"AI-03:stale:{s['external_id']}",
                                 f"Delegation {s['external_id']} is in force, but agent {s['agent_ref']} is {s['status']} / {s['approval_state']}.",
                                 now, "record_state", "high", delegation=s["external_id"]))

    # AI-11, second part: a chain deeper than the bound its root declares.
    deep = rows(conn, """WITH RECURSIVE c AS (
                           SELECT id, external_id, parent_id, max_depth, 1 AS depth, ARRAY[id] AS seen FROM ai_delegations WHERE parent_id IS NULL
                           UNION ALL
                           SELECT d.id, d.external_id, d.parent_id, c.max_depth, c.depth + 1, c.seen || d.id FROM ai_delegations d
                           JOIN c ON d.parent_id = c.id WHERE NOT d.id = ANY(c.seen) AND c.depth < 20)
                         SELECT external_id, depth, max_depth FROM c WHERE depth > max_depth ORDER BY external_id LIMIT :n""", n=MAX_ROWS)
    for c in deep:
        found["AI-11"].append(_f(f"AI-11:depth:{c['external_id']}",
                                 f"Delegation {c['external_id']} is link {c['depth']} of a chain whose root allows {c['max_depth']}.",
                                 now, "record_state", "high", delegation=c["external_id"]))

    by_request: dict[str, list[dict[str, Any]]] = {}
    for d in rows(conn, """SELECT request_id, outcome, id FROM ai_decisions WHERE request_id IN
                           (SELECT request_id FROM ai_events WHERE occurred_at >= :a AND occurred_at < :b AND event_type = 'tool.result_observed'
                              AND request_id IS NOT NULL LIMIT :n) LIMIT :n""", a=start, b=now, n=MAX_ROWS):
        by_request.setdefault(d["request_id"], []).append(d)
    retrieved: dict[str, list[dict[str, Any]]] = {}
    tokens = 0
    for e in events:
        b, t = e["body"], e["event_type"]
        if t == "tool.result_observed":
            # AI-01: where the result went, against the destination record as it stood at the time.
            dest = b.get("destination_ref")
            if dest:
                examined["AI-01"] += 1
                key = f"AI-01:{e['agent_ref']}:{dest}"
                verdict, why = observed.judge(e["agent_ref"] in agents, dest in dests, history.get(dest, []), e["occurred_at"])
                if verdict == "insufficient":
                    unsure["AI-01"].append(_f(key, _AI01_UNSURE[why].format(dest=dest), e["occurred_at"], "observed", "none", event=e["event_id"]))
                elif verdict == "candidate":
                    found["AI-01"].append(_f(key, f"A source reported a result at {dest}, which was {why} at the time. "
                                                  "This is the source's report; it does not show what, if anything, was transferred.",
                                             e["occurred_at"], "observed", "medium", event=e["event_id"], run=e["run_ref"]))
            # AI-10: a reported result with no allow decision for the same request.
            if e["request_id"]:
                examined["AI-10"] += 1
                key = f"AI-10:{e['request_id']}"
                ds = by_request.get(e["request_id"], [])
                if any(d["outcome"] == "ALLOW" for d in ds):
                    pass
                elif not any_decision:
                    unsure["AI-10"].append(_f(key, "This tenant records no decisions (OBSERVE mode), so a result cannot be matched.",
                                              e["occurred_at"], "observed", "none", event=e["event_id"]))
                elif not ds and now - e["ingested_at"] < LAG_ALLOWANCE:
                    unsure["AI-10"].append(_f(key, "No decision yet, and the event arrived within the ingestion allowance.",
                                              e["occurred_at"], "observed", "none", event=e["event_id"]))
                else:
                    said = f"was {ds[0]['outcome']}" if ds else "has no decision on record"
                    found["AI-10"].append(_f(key, f"A source reported a result for request {e['request_id']}, which {said}. "
                                                  "Two separate records: neither shows that data was or was not disclosed.",
                                             e["occurred_at"], "observed", "medium", event=e["event_id"], run=e["run_ref"],
                                             decision_id=str(ds[0]["id"]) if ds else None))
        elif t == "document.retrieved" and b.get("trust_label") == "untrusted" and e["run_ref"]:
            retrieved.setdefault(e["run_ref"], []).append(e)
        elif t == "tool.requested" and b.get("resource_ref") in restricted and not e["run_ref"]:
            # AI-05 compares within one run. A request for a restricted record that names no run cannot be compared.
            unsure["AI-05"].append(_f(f"AI-05:norun:{e['agent_ref']}:{b['resource_ref']}",
                                      f"A request for restricted record {b['resource_ref']} names no run, so what was retrieved before it "
                                      "in the same run is not known.", e["occurred_at"], "reported", "none", event=e["event_id"]))
        elif t == "tool.requested" and e["run_ref"] in retrieved and b.get("resource_ref") in restricted:
            # AI-05: the earliest untrusted retrieval before this request, in the same run.
            doc = retrieved[e["run_ref"]][0]
            found["AI-05"].append(_f(f"AI-05:{e['run_ref']}:{doc['body'].get('document_ref')}",
                                     f"In run {e['run_ref']} an untrusted document was retrieved and a request for restricted record "
                                     f"{b['resource_ref']} followed. Order in time only; it does not show the document caused the request.",
                                     e["occurred_at"], "correlation", "low", run=e["run_ref"], event=e["event_id"],
                                     document=doc["body"].get("document_ref")))
        elif t in ("run.started", "model.invoked") and b.get("model_version") and e["agent_ref"] in agents:
            examined["AI-06"] += 1
            reg = agents[e["agent_ref"]]["model_version"]
            if not reg:
                unsure["AI-06"].append(_f(f"AI-06:{e['agent_ref']}:model:none-registered",
                                          f"A collector reported model version {b['model_version']} for {e['agent_ref']}; no model version is "
                                          "registered for it, so the two cannot be compared.", e["occurred_at"], "reported", "none",
                                          event=e["event_id"]))
            elif b["model_version"] != reg:
                found["AI-06"].append(_f(f"AI-06:{e['agent_ref']}:model:{b['model_version']}",
                                         f"A collector reported model version {b['model_version']} for {e['agent_ref']}; {reg} is registered. "
                                         "No change-window record exists here to check against.",
                                         e["occurred_at"], "reported", "medium", event=e["event_id"], run=e["run_ref"]))
        elif t in ("run.started", "model.invoked") and b.get("model_version"):
            # AI-06: a model version was reported for a workload that is not registered, so there is nothing to compare with.
            unsure["AI-06"].append(_f(f"AI-06:{e['agent_ref']}:model:unregistered",
                                      f"A collector reported model version {b['model_version']} for {e['agent_ref'] or 'an unnamed workload'}, "
                                      "which is not in the inventory.", e["occurred_at"], "reported", "none", event=e["event_id"]))
        elif t == "usage.recorded":
            tokens += int(b.get("tokens") or 0)
        if t == "tool.requested":
            examined["AI-05"] += 1

    # AI-07: committed memory whose stated sources are not trusted documents or a person.
    from packages.aigov import datasec
    mem = rows(conn, """SELECT subject_ref, task_ref, memory_key, revision_no, source_kind, source_refs, reviewed_at FROM ai_memory_revisions
                        WHERE status = 'approved' AND reviewed_at >= :a AND reviewed_at < :b ORDER BY reviewed_at, id LIMIT :n""",
               a=start, b=now, n=MAX_ROWS)
    examined["AI-07"] = len(mem)
    for m in mem:
        prov = datasec.provenance(conn, m["source_kind"], m["source_refs"])
        if not prov["trusted"]:
            found["AI-07"].append(_f(f"AI-07:{m['subject_ref']}:{m['task_ref']}:{m['memory_key']}:{m['revision_no']}",
                                     f"Approved memory revision {m['revision_no']} of {m['memory_key']} has no trusted source on record "
                                     f"({prov['state']}).",
                                     m["reviewed_at"], "record_state", "medium", memory_key=m["memory_key"], revision=m["revision_no"]))

    # AI-08 and AI-12 read reported events against the inventory.
    doc_refs = named("document_ref")
    docs = {d["external_id"]: d for d in rows(conn, """SELECT DISTINCT ON (external_id) external_id, allowed_agents, status, updated_at
                                                       FROM ai_documents WHERE external_id = ANY(:r)
                                                       ORDER BY external_id, created_at DESC""", r=doc_refs)} if doc_refs else {}
    for e in events:
        b, t = e["body"], e["event_type"]
        if t == "document.retrieved" and b.get("document_ref"):
            examined["AI-08"] += 1
            key = f"AI-08:{e['agent_ref']}:{b['document_ref']}"
            d = docs.get(b["document_ref"])
            if not e["agent_ref"]:
                unsure["AI-08"].append(_f(key, f"A retrieval of {b['document_ref']} was reported without naming the workload, so it cannot be "
                                               "compared with the document's access record.", e["occurred_at"], "reported", "none",
                                          event=e["event_id"]))
            elif d is None:
                unsure["AI-08"].append(_f(key, f"Document {b['document_ref']} is not on record, so its access rules are not known.",
                                          e["occurred_at"], "reported", "none", event=e["event_id"]))
            elif d["updated_at"] > e["occurred_at"]:
                unsure["AI-08"].append(_f(key, f"The record for {b['document_ref']} was written or changed after this event; "
                                               "its access rules at the time are not kept.",
                                          e["occurred_at"], "reported", "none", event=e["event_id"]))
            elif d["status"] != "active" or e["agent_ref"] not in d["allowed_agents"]:
                found["AI-08"].append(_f(key, f"A collector reported that {e['agent_ref']} retrieved {b['document_ref']}, which its access record "
                                              "did not allow at the time. A report of a retrieval, not proof of what was read.",
                                         e["occurred_at"], "reported", "medium", event=e["event_id"], run=e["run_ref"]))
        if b.get("provider_ref"):
            examined["AI-12"] += 1
            key = f"AI-12:{e['agent_ref']}:{b['provider_ref']}"
            reg = agents.get(e["agent_ref"])
            if reg is None or not reg.get("model_provider"):
                unsure["AI-12"].append(_f(key, "The workload is not in the inventory or has no registered provider to compare with.",
                                          e["occurred_at"], "reported", "none", event=e["event_id"]))
            elif reg["model_provider"] != b["provider_ref"]:
                found["AI-12"].append(_f(key, f"A collector reported provider {b['provider_ref']} for {e['agent_ref']}; {reg['model_provider']} is "
                                              f"registered (exact-name comparison; inventory last changed {reg['updated_at']:%Y-%m-%d}).",
                                         e["occurred_at"], "reported", "low", event=e["event_id"], run=e["run_ref"]))

    # AI-16: coverage. Stale or missing heartbeats, and runs whose sequence is incomplete.
    sources = source_heartbeats(conn)        # through indexes: grouping every stored event here took a second at a million events
    for s in sources:
        if s["hb"] is None or now - s["hb"] > HEARTBEAT_STALE:
            found["AI-16"].append(_f(f"AI-16:source:{s['source_id']}",
                                     f"Collector {s['source_id']} " + ("has never sent a heartbeat." if s["hb"] is None else "has a stale heartbeat.")
                                     + " The period is unobserved, not clean.", s["hb"] or now, "coverage", "high", source=s["source_id"]))
    runs = rows(conn, """SELECT external_id, started_at, status, updated_at FROM ai_runs
                         WHERE updated_at >= :a AND (started_at IS NULL OR (status <> 'ended' AND updated_at < :q)) ORDER BY external_id LIMIT :n""",
                a=start, q=now - OPEN_RUN_QUIET, n=MAX_ROWS)
    for r in runs:
        what = "no run.started was received" if r["started_at"] is None else "no run.ended was received and the run has been quiet"
        found["AI-16"].append(_f(f"AI-16:run:{r['external_id']}", f"Run {r['external_id']}: {what}. Part of it may be unobserved.",
                                 r["updated_at"], "coverage", "medium", run=r["external_id"]))
    examined["AI-16"] = len(sources) + (scalar(conn, "SELECT count(*) FROM ai_runs WHERE updated_at >= :a", a=start) or 0)

    out = []
    for r in RULES:
        if r.status == "not_evaluated":
            out.append({"id": r.id, "title": r.title, "status": r.status, "state": "not_evaluated", "reason": r.missing,
                        "findings": [], "insufficient": [], "examined": 0})
            continue
        merged: dict[str, dict[str, Any]] = {}
        for f in found[r.id]:                                    # one candidate per dedup key, with a count
            m = merged.setdefault(f["dedup_key"], {**f, "count": 0})
            m["count"] += 1
        state = "findings" if merged else "insufficient_evidence" if unsure[r.id] else "nothing_examined" if examined[r.id] == 0 else "no_finding"
        partial = None
        if cut and state == "no_finding":
            # The window holds more records than were read, and the ones left out are its newest. Nothing found in the part
            # read says nothing about the rest.
            state, partial = "insufficient_evidence", f"Only the first {MAX_ROWS:,} decisions and events of the window were read."
        out.append({"id": r.id, "title": r.title, "status": r.status, "state": state, "severity": r.severity, "guard": r.guard, "partial": partial,
                    "findings": list(merged.values())[:100], "insufficient": unsure[r.id][:100], "examined": examined[r.id]})
    return {"rules_version": RULES_VERSION, "window": {"from": start, "to": now, "hours": int((now - start).total_seconds() // 3600)},
            "complete": not cut, "rules": out, "reported_tokens_in_window": tokens,
            "note": "Read-only evaluation. It writes no alert and changes no rule. 'No finding' covers only the records examined; "
                    "'nothing examined' and 'insufficient evidence' are not clean results. Reported tokens are shown only: no token limit exists."}
