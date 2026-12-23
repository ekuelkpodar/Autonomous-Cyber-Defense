import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from apps.api.deps import ApiError, Ctx, get_ctx, paginate
from apps.api.settings import Settings, get_settings
from packages.compliance import service as compliance
from packages.connectors.feeds import FEED_IDS, get_connector, sync_feed
from packages.connectors.ingest import match_findings
from packages.core.audit import audit
from packages.core.db import get_engine, jdump, one, plain, rows, scalar
from packages.core.outbox import enqueue
from packages.detection import attack, candidates, destinations, proposals
from packages.detection.evaluation import evaluate_rules
from packages.detection.replay import MAX_EVENTS as MAX_REPLAY_EVENTS
from packages.detection.replay import REPLAYABLE, ReplayTooLarge, replay_auth_burst
from packages.detection.rules import RULES
from packages.domain.contracts import DestinationReplay, DestinationRuleSettings, RuleProposalCreate, RuleProposalReview, RuleReplay, ScenarioCreate
from packages.graph import query as gq
from packages.graph.projection import reconcile
from packages.graph.store import GraphUnavailable, get_store
from packages.policy.engine import POLICY_VERSION
from packages.risk.scenario import simulate
from packages.risk.scoring import MODEL_VERSION, WEIGHTS

router = APIRouter(tags=["intelligence"])
ROOT = Path(__file__).resolve().parents[3]


@router.get("/health/live")
def live():
    return {"status": "ok"}


@router.get("/health/ready")
def ready(settings: Settings = Depends(get_settings)):
    checks = {}
    try:
        with get_engine(settings.database_url).connect() as conn:
            checks["database"] = "ok" if scalar(conn, "SELECT 1") == 1 else "failed"
            checks["schema"] = "ok" if scalar(conn, "SELECT to_regclass('public.audit_log') IS NOT NULL") else "not migrated"
    except Exception:  # noqa: BLE001
        checks["database"] = "unreachable"
    try:
        checks["graph"] = "ok" if get_store(settings).ping() else "failed"
    except Exception:  # noqa: BLE001
        checks["graph"] = "unreachable"
    ok = all(v == "ok" for v in checks.values())
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, 200 if ok else 503)


@router.get("/capabilities")
def capabilities(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return json.loads((ROOT / "catalog/capabilities.json").read_text())


@router.get("/tools")
def tools(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return json.loads((ROOT / "catalog/tools.json").read_text())


@router.get("/detection-rules")
def detection_rules(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return {"items": [r.__dict__ for r in RULES]}


@router.get("/detection-rules/evaluation")
def detection_rule_evaluation(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Rule quality estimated from this tenant's analyst dispositions; see the caveats in the response."""
    ctx.require("tenant.read")
    return evaluate_rules(ctx.conn)


def _destination_settings_view(stored: dict) -> dict:
    return {**stored, "rule": "unlisted-destination", "max_ranges": destinations.MAX_NETWORKS,
            "state": "configured" if stored["configured"] else "not_configured",
            "state_note": " ".join(x for x in (None if stored["configured"] else destinations.NOT_CONFIGURED,
                                               None if stored["usable"] else destinations.UNUSED) if x) or None,
            "note": destinations.SETTINGS_NOTE}


@router.get("/detection-rules/unlisted-destination/settings")
def destination_rule_settings(ctx: Ctx = Depends(get_ctx, scope="function")):
    """The ranges this tenant calls internal and the destinations it allows, as the rule uses them."""
    ctx.require("tenant.read")
    return _destination_settings_view(destinations.get_settings(ctx.conn))


@router.put("/detection-rules/unlisted-destination/settings")
def destination_rule_settings_put(body: DestinationRuleSettings, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Set the tenant's ranges and list. This changes which sensor records imported from now on raise an alert; it
    does not change the rule, and it judges no stored record again."""
    ctx.require("tenant.admin")
    try:
        stored = destinations.put_settings(ctx.conn, ctx.tenant_id, ctx.user_id, body.internal_ranges, body.allowed_destinations,
                                           body.expected_version)
    except destinations.RangeInputError as e:
        raise ApiError(422, "invalid_ranges", str(e)) from None
    except destinations.SettingsConflict:
        raise ApiError(409, "conflict", "The settings changed since they were read. Read them again.") from None
    return _destination_settings_view(stored)


@router.get("/detection-candidates")
def detection_candidates(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Rules that exist only as a replay. Detection does not run them and they raise no alert."""
    ctx.require("tenant.read")
    return {"items": list(candidates.CANDIDATES),
            "note": "A replay is evaluated on stored events when someone asks, with the ranges in the request, and stores nothing. "
                    "unlisted-destination is also a shipped rule since the owner's decision of 2026-12-22; the rule uses the "
                    "tenant's stored settings. Making any other candidate a rule is an owner decision and a code change."}


@router.post("/detection-candidates/unlisted-destination/replay")
def detection_candidate_replay(body: DestinationReplay, ctx: Ctx = Depends(get_ctx, scope="function")):
    """What the candidate destination rule would raise on this tenant's stored sensor records. Read-only: no alert is
    written, and the ranges and list in the request are used for this replay and not kept."""
    ctx.require("rule.replay")
    if body.since and body.until and body.since >= body.until:
        raise ApiError(422, "invalid_interval", "'since' must be before 'until'.")
    try:
        result = candidates.replay_unlisted_destination(ctx.conn, body.internal, body.allowed, body.since, body.until)
    except candidates.ReplayTooLarge:
        raise ApiError(422, "replay_too_large", "Too many events match for one replay; narrow the interval "
                       "with 'since' and 'until'.", details={"max_events": candidates.MAX_EVENTS}) from None
    except candidates.CandidateInputError as e:
        raise ApiError(422, "invalid_candidate", str(e)) from None
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="rule.candidate_replayed", object_type="detection_candidate",
          object_id="unlisted-destination", reason="read-only replay of stored events",
          after={"candidate": result["candidate"], "events_replayed": result["events_replayed"], "supplied": result["supplied"]},
          correlation_id=ctx.request_id)
    return result


@router.post("/detection-rules/{rule_id}/replay")
def detection_rule_replay(rule_id: str, body: RuleReplay, ctx: Ctx = Depends(get_ctx, scope="function")):
    """What a candidate threshold and window would have raised on this tenant's stored events,
    next to the rule as shipped. Read-only: no alert is written and the rule does not change."""
    ctx.require("rule.replay")
    if rule_id not in {r.id for r in RULES}:
        raise ApiError(404, "not_found", "Rule not found.")
    if rule_id not in REPLAYABLE:
        raise ApiError(422, "not_replayable", "This rule has no threshold or window to replay.")
    if body.since and body.until and body.since >= body.until:
        raise ApiError(422, "invalid_interval", "'since' must be before 'until'.")
    try:
        result = replay_auth_burst(ctx.conn, body.threshold, body.window_seconds, body.high_threshold, body.since, body.until)
    except ReplayTooLarge:
        raise ApiError(422, "replay_too_large", "Too many events match for one replay; narrow the interval "
                       "with 'since' and 'until'.", details={"max_events": MAX_REPLAY_EVENTS}) from None
    except ValueError:
        raise ApiError(422, "invalid_candidate", "high_threshold must be greater than threshold.") from None
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="rule.replayed", object_type="detection_rule",
          object_id=rule_id, reason="read-only replay of stored events",
          after={"candidate": result["candidate"], "events_replayed": result["events_replayed"]}, correlation_id=ctx.request_id)
    return result


@router.post("/detection-rules/{rule_id}/proposals", status_code=201)
def rule_proposal_create(rule_id: str, body: RuleProposalCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Put a candidate threshold and window on record for a second person to decide. The server runs
    the replay itself and stores it. A record only: the rule does not change, whatever is decided."""
    ctx.require("rule.propose")
    if rule_id not in {r.id for r in RULES}:
        raise ApiError(404, "not_found", "Rule not found.")
    if rule_id not in REPLAYABLE:
        raise ApiError(422, "not_replayable", "This rule has no threshold or window to propose a change to.")
    if body.since and body.until and body.since >= body.until:
        raise ApiError(422, "invalid_interval", "'since' must be before 'until'.")
    try:
        return proposals.create_proposal(ctx.conn, ctx.tenant_id, ctx.user_id, rule_id, body.threshold, body.window_seconds,
                                         body.high_threshold, body.since, body.until, body.rationale)
    except ReplayTooLarge:
        raise ApiError(422, "replay_too_large", "Too many events match for one replay; narrow the interval "
                       "with 'since' and 'until'.", details={"max_events": MAX_REPLAY_EVENTS}) from None
    except proposals.ProposalError as e:
        raise ApiError(e.status, e.code, e.message) from None
    except ValueError:
        raise ApiError(422, "invalid_candidate", "high_threshold must be greater than threshold.") from None


@router.get("/rule-proposals")
def rule_proposal_list(rule_id: str | None = Query(default=None, max_length=100), ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return {"items": proposals.list_proposals(ctx.conn, rule_id), "note": proposals.NOTE}


@router.get("/rule-proposals/{proposal_id}")
def rule_proposal_get(proposal_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    found = proposals.get_proposal(ctx.conn, _uuid(proposal_id))
    if found is None:
        raise ApiError(404, "not_found", "Proposal not found.")
    return found


@router.post("/rule-proposals/{proposal_id}/review")
def rule_proposal_review(proposal_id: str, body: RuleProposalReview, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Approve or reject. Not by the proposer. Approval is a record that a second person agreed; the
    rule itself is unchanged and changes only through a code change."""
    ctx.require("rule.review")
    try:
        return proposals.review_proposal(ctx.conn, ctx.tenant_id, ctx.user_id, _uuid(proposal_id), body.decision, body.comment)
    except proposals.ProposalError as e:
        refused = {"tenant_id": ctx.tenant_id, "actor_id": ctx.user_id, "action": "rule.proposal.review",
                   "object_type": "rule_change_proposal", "object_id": proposal_id, "decision": "deny",
                   "reason": "reviewer is the proposer", "correlation_id": ctx.request_id}
        raise ApiError(e.status, e.code, e.message, audit_entry=refused if e.code == "self_review_refused" else None) from None


@router.post("/rule-proposals/{proposal_id}/withdraw")
def rule_proposal_withdraw(proposal_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("rule.propose")
    try:
        return proposals.withdraw_proposal(ctx.conn, ctx.tenant_id, ctx.user_id, _uuid(proposal_id))
    except proposals.ProposalError as e:
        raise ApiError(e.status, e.code, e.message) from None


def _uuid(value: str) -> str:
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ApiError(404, "not_found", "Proposal not found.") from None


@router.get("/techniques")
def techniques(ctx: Ctx = Depends(get_ctx, scope="function")):
    """ATT&CK techniques in the loaded reference subset, with the rules mapped to each."""
    ctx.require("reference.read")
    items = rows(ctx.conn, """SELECT t.external_id, t.name, t.tactics, t.is_subtechnique, t.parent_external_id, t.url,
                                     t.attack_version,
                                     (SELECT count(DISTINCT countermeasure_id) FROM technique_countermeasures tc
                                      WHERE tc.attack_id = t.external_id) AS countermeasures
                              FROM techniques t ORDER BY t.external_id""")
    for t in items:
        t["rules"] = sorted(r for r, ids in attack.RULE_TECHNIQUES.items() if t["external_id"] in ids)
    return {"items": items, "note": attack.DISCLAIMER + " Only a subset of ATT&CK is loaded."}


@router.get("/techniques/{attack_id}")
def technique(attack_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    t = attack.technique(ctx.conn, attack_id)
    if t is None:
        raise ApiError(404, "not_found", "Technique not found in the loaded reference subset.")
    t["rules"] = sorted(r for r, ids in attack.RULE_TECHNIQUES.items() if attack_id in ids)
    t["note"] = attack.DISCLAIMER
    compliance.attach_linked_controls(ctx.conn, [t])
    return t


@router.get("/countermeasures")
def countermeasures(ctx: Ctx = Depends(get_ctx, scope="function")):
    """D3FEND countermeasures in the loaded reference subset."""
    ctx.require("reference.read")
    return {"items": rows(ctx.conn, "SELECT external_id, label, tactic, iri FROM countermeasures ORDER BY tactic, label"),
            "note": "Only the countermeasures D3FEND relates to the loaded ATT&CK subset are available."}


@router.get("/overview")
def overview(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Real counts from the tenant's records. Nothing here is hard-coded."""
    ctx.require("tenant.read")
    c = ctx.conn
    grouped = lambda sql: {r["k"]: r["n"] for r in rows(c, sql)}  # noqa: E731
    # One pass over assets for its three figures: each separate count read the tenant's whole table.
    assets = rows(c, """SELECT data_label AS k, count(*) AS n,
                               count(*) FILTER (WHERE owner IS NOT NULL AND criticality IS NOT NULL) AS complete
                        FROM assets GROUP BY 1""")
    return {
        "generated_at": datetime.now(UTC),
        "assets": sum(r["n"] for r in assets),
        "assets_with_owner_and_criticality": sum(r["complete"] for r in assets),
        "services": scalar(c, "SELECT count(*) FROM business_services"),
        # Kept by triggers on events (migration 0011): counting the table on every request did not scale.
        "events": scalar(c, "SELECT events FROM tenant_counters") or 0,
        "latest_event_observed_at": scalar(c, "SELECT max(observed_at) FROM events"),
        "latest_event_ingested_at": scalar(c, "SELECT max(ingested_at) FROM events"),
        "findings_by_status": grouped("SELECT status AS k, count(*) AS n FROM vulnerability_findings GROUP BY 1"),
        "alerts_by_status": grouped("SELECT status AS k, count(*) AS n FROM alerts GROUP BY 1"),
        "open_alerts_by_severity": grouped("SELECT severity AS k, count(*) AS n FROM alerts WHERE status <> 'closed' GROUP BY 1"),
        "incidents_by_status": grouped("SELECT status AS k, count(*) AS n FROM incidents GROUP BY 1"),
        "plans_by_state": grouped("SELECT state AS k, count(*) AS n FROM action_plans GROUP BY 1"),
        "quarantined_unresolved": scalar(c, "SELECT count(*) FROM quarantine WHERE NOT resolved"),
        "outbox_backlog": scalar(c, "SELECT count(*) FROM outbox WHERE status IN ('pending','processing')"),
        "outbox_dead": scalar(c, "SELECT count(*) FROM outbox WHERE status = 'dead'"),
        "data_labels": {r["k"]: r["n"] for r in assets},
        "emergency_stop": ctx.tenant["emergency_stop"],
        "policy_version": POLICY_VERSION,
        "reference_datasets": _datasets(ctx),
    }


def _datasets(ctx: Ctx) -> list[dict]:
    out = []
    for cid in FEED_IDS:
        spec = get_connector(cid).spec
        ds = one(ctx.conn, "SELECT * FROM reference_datasets WHERE source_id = :s ORDER BY loaded_at DESC LIMIT 1", s=cid)
        state = one(ctx.conn, "SELECT status, last_sync_at, last_error FROM connector_state WHERE connector_id = :c", c=cid)
        age_h = (datetime.now(UTC) - ds["retrieved_at"]).total_seconds() / 3600 if ds else None
        if ds is None:
            freshness = "never_loaded"
        elif spec.freshness_slo_hours is None:
            freshness = "static_fixture"
        else:
            freshness = "fresh" if age_h <= spec.freshness_slo_hours else "stale"
        out.append({"connector_id": cid, "title": spec.title, "mode": "live" if ctx.settings.allow_live_feeds and spec.allowed_hosts else spec.mode,
                    "data_classification": spec.data_classification, "integration_status": spec.integration_status,
                    "license": spec.license, "freshness_slo_hours": spec.freshness_slo_hours,
                    "freshness": freshness, "age_hours": round(age_h, 1) if age_h is not None else None,
                    "dataset": plain(ds) if ds else None, "tenant_sync": plain(state) if state else None})
    return out


@router.get("/connectors")
def connectors(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    catalog = json.loads((ROOT / "catalog/tools.json").read_text())
    return {"feeds": _datasets(ctx),
            "imports": [
                {"connector_id": "tenant-inventory-import", "title": "Tenant inventory (JSON / CSV import)",
                 "integration_status": "fixture-only", "mode": "import",
                 "last_job": one(ctx.conn, "SELECT status, accepted, quarantined, finished_at FROM import_jobs WHERE kind = 'inventory' ORDER BY created_at DESC LIMIT 1")},
                {"connector_id": "normalized-event-import", "title": "Security events (normalized JSON v1.0)",
                 "integration_status": "fixture-only", "mode": "import",
                 "last_job": one(ctx.conn, "SELECT status, accepted, duplicates, quarantined, finished_at FROM import_jobs WHERE kind = 'events' ORDER BY created_at DESC LIMIT 1")}],
            "planned": [t for t in catalog["items"] if t["integration_status"] == "planned" and t.get("priority")]}


@router.post("/connectors/{connector_id}/sync")
def sync(connector_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Approved read-only refresh of a shared reference feed from its bundled snapshot (or the
    allowlisted live source when ACIP_ALLOW_LIVE_FEEDS=true)."""
    ctx.require("connector.sync")
    if connector_id not in FEED_IDS:
        raise ApiError(404, "not_found", "Connector not found.")
    connector = get_connector(connector_id, live=ctx.settings.allow_live_feeds)
    try:
        result = sync_feed(ctx.conn, ctx.tenant_id, connector)
    except Exception as e:  # noqa: BLE001 - source failure is reported, never faked as success
        raise ApiError(502, "source_unavailable", "The source could not be read; previous data is unchanged.",
                       details={"error_type": type(e).__name__}) from None
    result["finding_matches"] = match_findings(ctx.conn, ctx.tenant_id)
    for topic in ("detect.findings", "risk.recompute", "graph.project"):
        enqueue(ctx.conn, ctx.tenant_id, topic, dedup_key=topic)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="connector.sync", object_type="connector",
          object_id=connector_id, reason=result["status"], after={"sha256": result["sha256"]}, correlation_id=ctx.request_id)
    return result


# ---- graph ----------------------------------------------------------------------------------
def _graph(call):
    """The graph is a projection in a separate store: when it is down, say so instead of
    returning an empty graph that would read as 'nothing is connected'."""
    try:
        return call()
    except GraphUnavailable:
        raise ApiError(503, "graph_unavailable", "The graph store is unavailable or the query timed out. "
                       "Other data is unaffected; retry shortly.") from None


@router.get("/graph/nodes")
def graph_nodes(ctx: Ctx = Depends(get_ctx, scope="function"), label: str | None = None, q: str | None = Query(default=None, max_length=100),
                limit: int = 50):
    ctx.require("tenant.read")
    return {"items": _graph(lambda: gq.search_nodes(ctx.tenant_id, label, q, limit, get_store(ctx.settings)))}


@router.get("/graph/neighborhood")
def graph_neighborhood(node_key: str = Query(max_length=200), ctx: Ctx = Depends(get_ctx, scope="function"),
                       hops: int = Query(default=gq.DEFAULT_HOPS, ge=1, le=gq.MAX_HOPS),
                       limit: int = Query(default=gq.DEFAULT_LIMIT, ge=1, le=gq.MAX_LIMIT),
                       rel: list[str] | None = Query(default=None)):
    ctx.require("tenant.read")
    result = _graph(lambda: gq.neighborhood(ctx.tenant_id, node_key, hops, limit, rel, get_store(ctx.settings)))
    if result is None:
        raise ApiError(404, "not_found", "Graph node not found.")
    return result


@router.get("/graph/impact")
def graph_impact(node_key: str = Query(max_length=200), ctx: Ctx = Depends(get_ctx, scope="function"),
                 hops: int = Query(default=gq.DEFAULT_PATH_HOPS, ge=1, le=gq.MAX_PATH_HOPS),
                 limit: int = Query(default=gq.DEFAULT_LIMIT, ge=1, le=gq.MAX_LIMIT)):
    """Which business services declare a dependency, direct or indirect, on this asset or service."""
    ctx.require("tenant.read")
    if gq.node_label(node_key) not in gq.PATH_ROOT_LABELS:
        raise ApiError(422, "unsupported_node", "Impact starts from an Asset or a BusinessService node.")
    result = _graph(lambda: gq.impact(ctx.tenant_id, node_key, hops, limit, get_store(ctx.settings)))
    if result is None:
        raise ApiError(404, "not_found", "Graph node not found.")
    return result


@router.get("/graph/relies-on")
def graph_relies_on(node_key: str = Query(max_length=200), ctx: Ctx = Depends(get_ctx, scope="function"),
                    hops: int = Query(default=gq.DEFAULT_PATH_HOPS, ge=1, le=gq.MAX_PATH_HOPS),
                    limit: int = Query(default=gq.DEFAULT_LIMIT, ge=1, le=gq.MAX_LIMIT)):
    """The assets a service rests on (through declared dependencies), with their open findings and
    alerts and the identities declared as authorized for them."""
    ctx.require("tenant.read")
    if gq.node_label(node_key) not in gq.PATH_ROOT_LABELS:
        raise ApiError(422, "unsupported_node", "Starts from an Asset or a BusinessService node.")
    result = _graph(lambda: gq.relies_on(ctx.tenant_id, node_key, hops, limit, get_store(ctx.settings)))
    if result is None:
        raise ApiError(404, "not_found", "Graph node not found.")
    return result


@router.get("/graph/paths")
def graph_paths(src: str = Query(alias="from", max_length=200), dst: str = Query(alias="to", max_length=200),
                ctx: Ctx = Depends(get_ctx, scope="function"),
                hops: int = Query(default=gq.DEFAULT_PATH_HOPS, ge=1, le=gq.MAX_PATH_HOPS)):
    """Shortest declared dependency paths between two asset or service nodes."""
    ctx.require("tenant.read")
    if any(gq.node_label(k) not in gq.PATH_ROOT_LABELS for k in (src, dst)):
        raise ApiError(422, "unsupported_node", "Paths run between Asset and BusinessService nodes.")
    result = _graph(lambda: gq.dependency_paths(ctx.tenant_id, src, dst, hops, get_store(ctx.settings)))
    if result is None:
        raise ApiError(404, "not_found", "Graph node not found.")
    return result


@router.get("/graph/reconcile")
def graph_reconcile(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return _graph(lambda: reconcile(ctx.conn, ctx.tenant_id, get_store(ctx.settings)))


# ---- risk -----------------------------------------------------------------------------------
@router.get("/risk/assessments")
def risk_assessments(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    out = paginate(ctx.conn, """
        SELECT r.*, a.name AS asset_name, a.external_id AS asset_external_id, v.external_id AS vulnerability,
               v.namespace AS vulnerability_namespace, f.status AS finding_status
        FROM {page} r JOIN assets a ON a.id = r.asset_id
        JOIN vulnerability_findings f ON f.id = r.finding_id JOIN vulnerabilities v ON v.id = f.vulnerability_id
        WHERE true""", {}, limit, cursor, alias="r", page_of="risk_assessments")
    # A control-gap value holds only while the evidence behind it is valid. Past that moment the stored
    # score is flagged and a recomputation is queued; nothing waits for a scheduled job.
    now = datetime.now(UTC)
    for r in out["items"]:
        until = r["inputs"].get("control_gap_valid_until")
        r["control_gap_stale"] = bool(until) and datetime.fromisoformat(until) <= now
    # Only a finding that is still scored can be brought up to date: a closed one keeps its last row, and asking
    # again for it would queue a recomputation on every read.
    if scalar(ctx.conn, """SELECT 1 FROM risk_assessments r JOIN vulnerability_findings f ON f.id = r.finding_id
                           WHERE f.status IN ('open', 'candidate')
                             AND (r.inputs->>'control_gap_valid_until')::timestamptz <= now() LIMIT 1"""):
        enqueue(ctx.conn, ctx.tenant_id, "risk.recompute", dedup_key="risk.recompute")
    out["model"] = {"version": MODEL_VERSION, "weights": WEIGHTS,
                    "disclaimer": "Heuristic priority for ordering review work. Not a probability or financial estimate."}
    return out


@router.post("/risk/scenarios", status_code=201)
def risk_scenario(body: ScenarioCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("risk.simulate")
    services = {str(s["id"]): s for s in rows(ctx.conn, "SELECT id, name, criticality, rto_minutes FROM business_services")}
    unknown = [s for s in body.disrupted_service_ids if s not in services]
    if unknown:
        raise ApiError(404, "not_found", "One or more services were not found.")
    deps = [{"service_id": str(d["service_id"]), "depends_on_id": str(d["depends_on_id"]), "redundant": d["redundant"],
             "confidence": float(d["confidence"]), "dependency_type": d["dependency_type"]}
            for d in rows(ctx.conn, "SELECT * FROM service_dependencies")]
    result = {"seed": body.seed, "deterministic": True,
              "with_redundancy": simulate(services, deps, body.disrupted_service_ids, body.max_depth, True),
              "without_redundancy": simulate(services, deps, body.disrupted_service_ids, body.max_depth, False),
              "recommended_investigation": "Confirm the documented dependencies with service owners before relying on this result.",
              "disclaimer": "What-if over documented dependencies. Not a prediction of real cascading failure."}
    row = one(ctx.conn, """INSERT INTO risk_scenarios (tenant_id, name, request, result, model_version, actor_id)
                           VALUES (:t, :n, CAST(:rq AS jsonb), CAST(:rs AS jsonb), :mv, :a) RETURNING id, created_at""",
              t=ctx.tenant_id, n=body.name, rq=jdump(body.model_dump()), rs=jdump(result),
              mv=result["with_redundancy"]["model_version"], a=ctx.user_id)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="risk.scenario", object_type="risk_scenario",
          object_id=str(row["id"]), correlation_id=ctx.request_id)
    return {"id": row["id"], "name": body.name, **result}
