"""Local, reversible containment of an AI agent. Every step is a person's request; nothing outside the application changes."""
from fastapi import APIRouter, Depends, Query

from apps.api.deps import ApiError, Ctx, get_ctx
from packages.aigov import autonomy, containment, domains, frameworks, fwversions
from packages.aigov.contracts import ContainmentDecision, ContainmentIn, ContainmentStep
from packages.core.db import one, plain

router = APIRouter(tags=["ai-containment"])


def _run(fn, *a, **kw):
    try:
        return plain(fn(*a, **kw))
    except containment.ContainmentError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.get("/ai/containment/actions")
def containment_actions(ctx: Ctx = Depends(get_ctx, scope="function")):
    """The typed action catalog: what is implemented, with its preconditions, and what is only named."""
    ctx.require("tenant.read")
    return {"actions": list(containment.ACTIONS), "gateway_mode": ctx.settings.ai_gateway_mode,
            "can_apply_now": ctx.settings.ai_gateway_mode == "LOCAL_ENFORCE", "note": containment.NOTE}


@router.get("/ai/containment")
def list_containments(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return plain(containment.listing(ctx.conn))


@router.get("/ai/containment/{containment_id}")
def get_containment(containment_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    try:
        out = containment.get(ctx.conn, containment_id)
    except Exception:  # noqa: BLE001 - an id that is not a uuid is "not found"
        out = None
    if out is None:
        raise ApiError(404, "not_found", "Containment not found.")
    return plain(out)


@router.post("/ai/containment", status_code=201)
def propose_containment(body: ContainmentIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Propose pausing one agent. Needs an alert that holds a denied request of the agent and a stored what-if of the pause."""
    ctx.require("ai.containment.operate")
    return _run(containment.propose, ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.post("/ai/containment/{containment_id}/decision")
def decide_containment(containment_id: str, body: ContainmentDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Authorize or reject a proposal. Never by the person who proposed it."""
    ctx.require("ai.containment.authorize")
    return _run(containment.decide, ctx.conn, ctx.tenant_id, ctx.user_id, containment_id, body.decision, body.comment, body.expected_version)


@router.post("/ai/containment/{containment_id}/withdraw")
def withdraw_containment(containment_id: str, body: ContainmentStep, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.containment.operate")
    return _run(containment.withdraw, ctx.conn, ctx.tenant_id, ctx.user_id, containment_id, body.expected_version)


@router.post("/ai/containment/{containment_id}/apply")
def apply_containment(containment_id: str, body: ContainmentStep, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Apply an authorized pause for its lease. Only in LOCAL_ENFORCE; the answer says whether the effect was confirmed."""
    ctx.require("ai.containment.operate")
    return _run(containment.apply, ctx.conn, ctx.tenant_id, ctx.user_id, containment_id, body.expected_version, ctx.settings.ai_gateway_mode)


@router.post("/ai/containment/{containment_id}/release")
def release_containment(containment_id: str, body: ContainmentStep, ctx: Ctx = Depends(get_ctx, scope="function")):
    """End a pause before its lease does, or close one whose lease has ended."""
    ctx.require("ai.containment.operate")
    return _run(containment.release, ctx.conn, ctx.tenant_id, ctx.user_id, containment_id, body.expected_version)


@router.post("/ai/containment/{containment_id}/verify")
def verify_containment(containment_id: str, body: ContainmentStep, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Evaluate the stored probes again and record the verdict. Never by the person who applied the containment."""
    ctx.require("ai.containment.verify")
    return _run(containment.verify, ctx.conn, ctx.tenant_id, ctx.user_id, containment_id, body.expected_version)


@router.get("/ai/coverage/domains")
def domain_coverage(ctx: Ctx = Depends(get_ctx, scope="function"), domain: str | None = Query(default=None, pattern=r"^D(0[1-9]|1[0-9]|20)$"),
                    dimension: str | None = Query(default=None), state: str | None = Query(default=None)):
    """The 20 domains and 80 categories of the internal AI risk taxonomy, with the state of each dimension derived from
    named, tested controls, the denominators, and which kinds of record this tenant has sent at all."""
    ctx.require("tenant.read")
    # "is not None", not truth: an empty value is a value that is not in the list.
    if ((dimension is None) != (state is None) or (dimension is not None and dimension not in domains.DIMENSIONS)
            or (state is not None and state not in domains.STATES)):
        raise ApiError(422, "bad_filter", "Give dimension and state together, each from the lists this endpoint returns.")
    return plain(domains.coverage(ctx.conn, frameworks.latest_reviews(ctx.conn), domain, dimension, state, fwversions.catalog_input(ctx.conn)))


@router.get("/ai/autonomy")
def autonomy_table(ctx: Ctx = Depends(get_ctx, scope="function"), agent_ref: str | None = Query(default=None, min_length=1, max_length=128)):
    """How far this application may go by itself: the table, and for one agent the present ceiling with the reason for
    every cap. The ceiling is for evidence that is a stored policy denial; weaker evidence allows less."""
    ctx.require("tenant.read")
    out = autonomy.table()
    if agent_ref is not None:
        row = one(ctx.conn, "SELECT s.safety_class FROM ai_agents g JOIN assets s ON s.id = g.asset_id WHERE g.external_id = :e", e=agent_ref)
        if row is None:
            raise ApiError(404, "not_found", "No agent with this reference is in the AI inventory.")
        out["agent"] = {"agent_ref": agent_ref, **autonomy.ceiling("policy_denial", ctx.settings.ai_gateway_mode, row["safety_class"])}
    return out
