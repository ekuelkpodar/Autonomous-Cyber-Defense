"""AI governance API: inventory, runtime events, authorization decisions, reviews, coverage.

Nothing here reaches outside the application. POST /ai/decisions evaluates a proposal from records this
server holds; in LOCAL_ENFORCE an ALLOW also inserts one row with the in-process demo tool.
"""
import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse

from apps.api.deps import ApiError, Ctx, get_ctx, get_or_404, paginate
from packages.aigov import baselines, correlate, decide, grantuse, intake, rules, service
from packages.aigov.contracts import AiEventBatch, AiInventoryImport, AiReviewDecision, ProposalIn
from packages.core.db import one, plain, rows

router = APIRouter(tags=["ai-governance"])

MODE_TEXT = {
    "OBSERVE": "Imported events are recorded. Proposed actions are not evaluated.",
    "SHADOW": "Proposed actions are evaluated and recorded as what would happen. Nothing runs and no budget is used.",
    "LOCAL_ENFORCE": "Proposed actions are evaluated; an allowed one runs the in-process demo tool, which only writes a row "
                     "in this application's database. Nothing outside the application is reached.",
}


def _fail(e: service.AiError) -> ApiError:
    return ApiError(e.status, e.code, e.message)


@router.get("/ai/mode")
def mode(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    m = ctx.settings.ai_gateway_mode
    return {"mode": m, "meaning": MODE_TEXT[m], "policy_version": decide.AI_POLICY_VERSION, "modes": list(decide.MODES),
            "coverage_note": "Only requests sent to this service are decided. An agent that does not route its tool calls "
                             "through it is not constrained by it; see docs/ai-governance.md."}


@router.post("/ai/inventory", status_code=201)
def import_inventory(body: AiInventoryImport, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    return service.import_inventory(ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.get("/ai/assets")
def list_agents(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                status: str | None = Query(None, max_length=20), approval_state: str | None = Query(None, max_length=20)):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT g.*, a.external_id AS asset_external_id, a.name AS asset_name FROM ai_agents g
                                 JOIN assets a ON a.id = g.asset_id
                                 WHERE (CAST(:s AS text) IS NULL OR g.status = :s) AND (CAST(:ap AS text) IS NULL OR g.approval_state = :ap)""",
                    {"s": status, "ap": approval_state}, limit, cursor, alias="g")


@router.get("/ai/assets/{agent_id}")
def get_agent(agent_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    agent = get_or_404(ctx.conn, "ai_agents", agent_id, "AI agent")
    agent["delegations"] = rows(ctx.conn, """SELECT id, external_id, delegator_ref, task_ref, purpose, allowed_actions, allowed_tools,
                                               resource_refs, destination_refs, classification_ceiling, starts_at, expires_at, revoked_at,
                                               budget_calls, calls_used, parent_id FROM ai_delegations
                                             WHERE agent_id = :a ORDER BY starts_at DESC LIMIT 200""", a=agent["id"])
    agent["services"] = rows(ctx.conn, """SELECT s.id, s.external_id, s.name, s.criticality FROM asset_services x
                                          JOIN business_services s ON s.id = x.service_id WHERE x.asset_id = :a ORDER BY s.name""",
                             a=agent["asset_id"])
    return agent


@router.get("/ai/tools")
def list_tools(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 100, cursor: str | None = None,
               status: str | None = Query(None, max_length=20)):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM ai_tools WHERE (CAST(:s AS text) IS NULL OR status = :s)", {"s": status}, limit, cursor)


@router.get("/ai/tools/{external_id}/versions")
def tool_versions(external_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Every registered version of one tool and what changed from one to the next. Metadata only."""
    ctx.require("tenant.read")
    versions = rows(ctx.conn, """SELECT id, tool_version, name, server_ref, manifest_sha256, actions, status, created_at, updated_at
                                 FROM ai_tools WHERE external_id = :e ORDER BY created_at, tool_version LIMIT 100""", e=external_id[:200])
    if not versions:
        raise ApiError(404, "not_found", "Tool not found.")
    changes = []
    for prev, cur in zip(versions, versions[1:], strict=False):
        a, b = set(prev["actions"]), set(cur["actions"])
        changes.append({"from": prev["tool_version"], "to": cur["tool_version"], "actions_added": sorted(b - a),
                        "actions_removed": sorted(a - b), "manifest_changed": prev["manifest_sha256"] != cur["manifest_sha256"],
                        "server_changed": prev["server_ref"] != cur["server_ref"], "status": cur["status"]})
    return {"external_id": external_id, "versions": versions, "changes": changes,
            "note": "A version is eligible only while its status is approved and the reported manifest digest matches."}


@router.get("/ai/destinations")
def list_destinations(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 100, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM ai_destinations WHERE true", {}, limit, cursor)


@router.get("/ai/destinations/{external_id}/history")
def destination_history(external_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Each state the destination has had, dated by when this platform recorded it. Append-only."""
    ctx.require("tenant.read")
    items = rows(ctx.conn, """SELECT status, max_classification, effective_from, changed_by FROM ai_destination_revisions
                              WHERE external_id = :e ORDER BY effective_from, id LIMIT 500""", e=external_id[:200])
    if not items:
        raise ApiError(404, "not_found", "Destination not found.")
    return {"external_id": external_id, "revisions": items,
            "note": "Dated by when the change was recorded here, not by when it was decided elsewhere."}


@router.get("/ai/delegations")
def list_delegations(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT d.*, g.external_id AS agent_ref, (d.revoked_at IS NOT NULL) AS revoked,
                                   (d.expires_at <= now()) AS expired FROM ai_delegations d JOIN ai_agents g ON g.id = d.agent_id WHERE true""",
                    {}, limit, cursor, alias="d")


@router.get("/ai/delegations/{delegation_id}/history")
def delegation_history(delegation_id: uuid.UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Every set of limits the delegation has had, oldest first. Append-only: a replaced grant stays readable."""
    ctx.require("tenant.read")
    out = service.delegation_history(ctx.conn, str(delegation_id))
    if out is None:
        raise ApiError(404, "not_found", "Delegation not found.")
    return out


@router.get("/ai/delegations/{delegation_id}/requests")
def delegation_requests(delegation_id: uuid.UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    """What the delegation grants next to what was requested under it here. A request is not use; no request is not disuse."""
    ctx.require("tenant.read")
    out = grantuse.compare(ctx.conn, str(delegation_id))
    if out is None:
        raise ApiError(404, "not_found", "Delegation not found.")
    return plain(out)


@router.post("/ai/delegations/{delegation_id}/revoke")
def revoke(delegation_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    get_or_404(ctx.conn, "ai_delegations", delegation_id, "Delegation")
    return service.revoke_delegation(ctx.conn, ctx.tenant_id, ctx.user_id, delegation_id)


@router.post("/ai/events/batches", status_code=201)
def import_events(body: AiEventBatch, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("events.import")
    if intake.unsigned_refused(ctx.conn):
        # The tenant accepts AI events only as batches signed with a registered collector key. Nothing of the batch is kept.
        raise ApiError(403, "unsigned_batches_refused",
                       "This tenant accepts AI events only as batches signed with a registered collector key. Nothing was stored.",
                       audit_entry={"tenant_id": ctx.tenant_id, "actor_id": ctx.user_id, "action": "ai.events.unsigned_refused",
                                    "object_type": "ai_event_batch", "decision": "deny",
                                    "reason": "the tenant's intake setting refuses unsigned batches", "correlation_id": ctx.request_id})
    return service.import_events(ctx.conn, ctx.tenant_id, ctx.user_id, body.events)


@router.get("/ai/runs")
def list_runs(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT r.*, (SELECT count(*) FROM ai_decisions d WHERE d.run_ref = r.external_id) AS decisions,
                                   (SELECT count(*) FROM ai_decisions d WHERE d.run_ref = r.external_id AND d.outcome = 'DENY') AS denied,
                                   (SELECT count(*) FROM ai_events e WHERE e.run_ref = r.external_id) AS events,
                                   (SELECT max(e.occurred_at) FROM ai_events e WHERE e.run_ref = r.external_id) AS last_event_at
                                 FROM ai_runs r WHERE true""", {}, limit, cursor, alias="r")


@router.get("/ai/runs/{run_id}")
def get_run(run_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    view = service.run_view(ctx.conn, run_id[:200])
    if view is None:
        raise ApiError(404, "not_found", "Run not found.")
    return view


@router.post("/ai/decisions")
def decide_proposal(body: ProposalIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.propose")
    try:
        return plain(service.evaluate(ctx.conn, ctx.tenant_id, ctx.user_id, ctx.settings.ai_gateway_mode, body))
    except service.AiError as e:
        raise _fail(e) from None
    except service.AiUnavailable:
        # Not a deny: nothing was evaluated. Nothing ran, and the caller must not treat this as permission.
        return JSONResponse({"outcome": "UNAVAILABLE", "reason_codes": ["facts_unavailable"], "local_effect": None,
                             "what_happened": "not evaluated; nothing ran"}, status_code=503)


@router.get("/ai/decisions")
def list_decisions(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                   outcome: str | None = Query(None, max_length=20)):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM ai_decisions WHERE (CAST(:o AS text) IS NULL OR outcome = :o)", {"o": outcome}, limit, cursor)


@router.get("/ai/decisions/{decision_id}")
def get_decision(decision_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    d = get_or_404(ctx.conn, "ai_decisions", decision_id, "Decision")
    d["what_happened"] = service.WORDING[(d["mode"], d["outcome"])]
    d["local_effect"] = one(ctx.conn, "SELECT kind, summary, observed_at FROM ai_fixture_effects WHERE decision_id = :d", d=d["id"])
    d["review"] = one(ctx.conn, "SELECT id, status, reviewed_at, expires_at, consumed_at, version FROM ai_reviews WHERE decision_id = :d", d=d["id"])
    d["superseded_by_newer_policy"] = d["policy_version"] != decide.AI_POLICY_VERSION
    return d


@router.get("/ai/reviews")
def list_reviews(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT r.*, d.agent_ref, d.action, d.tool_ref, d.resource_ref, d.destination_ref, d.run_ref, d.facts,
                                   d.reason_codes->>0 AS held_because,
                                   (r.status = 'pending' AND r.expires_at <= now()) AS expired
                                 FROM ai_reviews r JOIN ai_decisions d ON d.id = r.decision_id WHERE true""", {}, limit, cursor, alias="r")


@router.post("/ai/reviews/{review_id}/decision")
def review(review_id: str, body: AiReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.review")
    get_or_404(ctx.conn, "ai_reviews", review_id, "Review")
    try:
        return service.decide_review(ctx.conn, ctx.tenant_id, ctx.user_id, review_id, body)
    except service.AiError as e:
        raise _fail(e) from None


@router.get("/ai/coverage")
def coverage(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return service.coverage(ctx.conn)


@router.get("/ai/rules")
def rule_catalog(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return rules.catalog()


@router.get("/ai/rules/evaluate")
def rule_evaluate(ctx: Ctx = Depends(get_ctx, scope="function"), hours: int = Query(24, ge=1, le=168)):
    """Every AI rule over the last hours, read-only. Candidates for a person; nothing is written."""
    ctx.require("tenant.read")
    return plain(rules.evaluate(ctx.conn, hours))


@router.get("/ai/baselines")
def baseline_view(ctx: Ctx = Depends(get_ctx, scope="function"), days: int = Query(14, ge=7, le=30),
                  limit: int = Query(baselines.AGENTS_SHOWN, ge=1, le=baselines.AGENTS_MAX), above_only: bool = False):
    """Each agent's daily counts against its own earlier days. Read-only; a prompt to look, not an alert. At most
    ``limit`` agents are returned, by name; ``above_only`` keeps those with a count above its usual range."""
    ctx.require("tenant.read")
    return plain(baselines.view(ctx.conn, days, limit=limit, above_only=above_only))


@router.get("/ai/alerts/{alert_id}/related")
def alert_related(alert_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Records related to one AI alert, with exact and inferred joins kept apart. Read-only."""
    ctx.require("tenant.read")
    out = correlate.related(ctx.conn, alert_id[:64])
    if out is None:
        raise ApiError(404, "not_found", "AI alert not found.")
    return plain(out)
