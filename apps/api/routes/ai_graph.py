"""AI inventory over time: the dependency view, retained snapshots, their comparison and what-if runs.

Everything here reads declared records. A what-if stores its own run and changes nothing else.
"""
import uuid
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import AwareDatetime

from apps.api.deps import ApiError, Ctx, get_ctx, paginate
from packages.aigov import frameworks, fwversions, integrations, mappings, overview, sectors, service, specialists, whatif
from packages.aigov.contracts import CategoryMappingIn, CategoryMappingReview, CategoryStatementIn, LinkReviewIn, SnapshotIn, WhatIfIn
from packages.core.db import plain, scalar
from packages.policy.engine import authorize

router = APIRouter(tags=["ai-resilience"])


def _run(fn, *a, **kw):
    try:
        return plain(fn(*a, **kw))
    except service.AiError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.get("/ai/overview")
def ai_overview(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Counts of stored AI records with their denominators, collector freshness, and stored states that wait for a person."""
    ctx.require("tenant.read")
    return plain(overview.overview(ctx.conn, ctx.settings.ai_gateway_mode))


@router.get("/ai/dependencies")
def dependencies(ctx: Ctx = Depends(get_ctx, scope="function"), as_of: AwareDatetime | None = Query(default=None)):
    """The declared AI inventory now, or as a retained snapshot held it. With ``as_of`` and no snapshot the answer
    is "not available" with the reason; nothing is reconstructed."""
    ctx.require("tenant.read")
    out = _run(whatif.as_of, ctx.conn, as_of)
    waiting = scalar(ctx.conn, "SELECT count(*) FROM outbox WHERE topic = 'graph.project' AND status = 'pending'")
    return {**out, "max_records_per_kind": whatif.MAX_RECORDS,
            "graph_projection": {"pending_messages": waiting,
                                 "note": "This view is read from PostgreSQL. The graph may lag by the pending messages; "
                                         "no decision reads the graph."}}


@router.post("/ai/snapshots", status_code=201)
def retain_snapshot(body: SnapshotIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    return _run(whatif.retain, ctx.conn, ctx.tenant_id, ctx.user_id, body.label)


@router.get("/ai/snapshots")
def list_snapshots(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT id, created_at, label, snapshot_version, digest, counts, taken_at, taken_by
                                 FROM ai_snapshots WHERE true""", {}, limit, cursor)


@router.get("/ai/snapshots/compare")
def compare_snapshots(a: uuid.UUID, b: uuid.UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    left, right = _run(whatif.stored, ctx.conn, str(a)), _run(whatif.stored, ctx.conn, str(b))
    head = lambda s: {k: s[k] for k in ("id", "label", "digest", "taken_at", "counts")}   # noqa: E731
    return {"a": head(left), "b": head(right), "identical": left["digest"] == right["digest"],
            "differences": whatif.diff(left["content"], right["content"]),
            "note": "Two retained states are compared by reference. What happened between them, and when, is not recorded."}


@router.post("/ai/simulations", status_code=201)
def simulate(body: WhatIfIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """One what-if on declared records. It is stored with its snapshot digest and model version; it pauses,
    revokes and changes nothing."""
    ctx.require("ai.propose")
    return _run(whatif.run, ctx.conn, ctx.tenant_id, ctx.user_id, body.scenario.model_dump(),
                str(body.snapshot_id) if body.snapshot_id else None, body.at, datetime.now(UTC))


@router.get("/ai/simulations")
def list_simulations(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT id, created_at, snapshot_id, snapshot_version, snapshot_digest, model_version, scenario,
                                        evaluated_at, result->'scenario_result' AS summary, requested_by
                                 FROM ai_simulations WHERE true""", {}, limit, cursor)


@router.get("/ai/specialists")
def list_specialists(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return specialists.catalog()


@router.post("/ai/specialists/{specialist_id}/run")
def run_specialist(specialist_id: str, body: dict, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Run one read-only specialist with its own typed input. The result is a suggestion and approves nothing."""
    ctx.require("ai.propose")
    if specialist_id == "independent_verification":
        ctx.require("audit.read")          # it reports the audit chain's verdict, which GET /audit/verify keeps to this permission
    return _run(specialists.run, ctx.conn, ctx.tenant_id, ctx.user_id, specialist_id[:64], body)


@router.get("/ai/frameworks")
def list_frameworks(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Published frameworks by identifier, and the maintainers' proposed links from AI rules, each with the latest
    review a person recorded for this catalog version, if any."""
    ctx.require("tenant.read")
    return plain(frameworks.catalog(frameworks.latest_reviews(ctx.conn), fwversions.catalog_input(ctx.conn)))


@router.get("/ai/frameworks/versions")
def framework_versions(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Stored versions of the ATLAS identifier list, which one is in use, and the history of that choice. Versions are
    stored and put in use by an operator with ``scripts/framework_import.py``; no request can do either."""
    ctx.require("tenant.read")
    return plain({**fwversions.versions(ctx.conn, fwversions.ATLAS), "bundled_version": frameworks.BUNDLED_ATLAS_VERSION})


@router.get("/ai/frameworks/versions/compare")
def compare_framework_versions(base: UUID, other: UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    """What differs between two stored versions, and which proposed rule links the other version would leave without
    their identifier. Read-only: it puts neither in use."""
    ctx.require("tenant.read")
    linked: dict[str, list[str]] = {}
    for rule, framework, item in sorted(frameworks.link_keys()):
        if framework == "mitre-atlas":
            linked.setdefault(item, []).append(rule)
    try:
        return plain(fwversions.compare(ctx.conn, fwversions.ATLAS, str(base), str(other), linked))
    except LookupError:
        raise ApiError(404, "not_found", "No such version.") from None


def _mapping(fn, ctx: Ctx, body, *extra):
    try:
        return plain(fn(ctx.conn, ctx.tenant_id, ctx.user_id, body.category_id, body.framework, body.item, *extra, body.reason,
                        fwversions.catalog_input(ctx.conn)))
    except mappings.MappingError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.get("/ai/coverage/mappings")
def category_mappings(ctx: Ctx = Depends(get_ctx, scope="function")):
    """This tenant's own mappings from an AI risk category to a framework record: who proposed each, who reviewed it,
    and whether the list in use still holds the record. Opinions of two people; not evidence, conformance or coverage."""
    ctx.require("tenant.read")
    return plain(mappings.listing(ctx.conn, fwversions.catalog_input(ctx.conn)))


@router.get("/ai/coverage/statements")
def category_statements(ctx: Ctx = Depends(get_ctx, scope="function")):
    """This tenant's own statement per AI risk category: owner, residual risk as rated by a person here, or not applicable."""
    ctx.require("tenant.read")
    return plain(mappings.statements(ctx.conn))


@router.post("/ai/coverage/statements", status_code=201)
def state_category(body: CategoryStatementIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record a statement about one category. A later statement is a new row; none is changed."""
    ctx.require("ai.review")
    try:
        return plain(mappings.state_category(ctx.conn, ctx.tenant_id, ctx.user_id, body.category_id, body.owner, body.residual_risk,
                                             body.not_applicable, body.reason))
    except mappings.MappingError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.post("/ai/coverage/mappings", status_code=201)
def propose_category_mapping(body: CategoryMappingIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """State that a category relates to a listed framework record. It stands as proposed until another person reviews it."""
    ctx.require("ai.inventory.write")
    return _mapping(mappings.propose, ctx, body)


@router.post("/ai/coverage/mappings/review", status_code=201)
def review_category_mapping(body: CategoryMappingReview, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Accept or reject a proposed mapping. The person who proposed it cannot."""
    ctx.require("ai.review")
    return _mapping(mappings.review, ctx, body, body.decision)


@router.post("/ai/coverage/mappings/withdraw", status_code=201)
def withdraw_category_mapping(body: CategoryMappingIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Withdraw a proposed or accepted mapping. The earlier rows stay."""
    if not authorize(ctx.role, "ai.inventory.write").allow:       # either of the two roles that can state or review one
        ctx.require("ai.review")
    return _mapping(mappings.withdraw, ctx, body)


@router.post("/ai/frameworks/links/review", status_code=201)
def review_framework_link(body: LinkReviewIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """One person's decision on one proposed link. It is an opinion that the link is apt, not evidence of conformance."""
    ctx.require("ai.review")
    try:
        return plain(frameworks.review_link(ctx.conn, ctx.tenant_id, ctx.user_id, body.rule, body.framework, body.item,
                                            body.decision, body.reason))
    except LookupError:
        raise ApiError(404, "not_found", "No such proposed link.") from None


@router.get("/ai/sectors")
def list_sectors(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Sixteen proposed sector profiles. Each is marked exercised only when a test runs its exercise; none describes a real facility."""
    ctx.require("tenant.read")
    return sectors.catalog()


def _integrations_on(ctx: Ctx) -> None:
    if not ctx.settings.integrations_enabled:
        raise ApiError(409, "integrations_disabled", "Integration contracts are off (ACIP_INTEGRATIONS_ENABLED). Nothing was read.")


@router.get("/ai/integrations")
def list_integrations(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return integrations.catalog(ctx.settings.integrations_enabled)


@router.post("/ai/integrations/documents/check")
def check_integration_document(body: dict, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Validate one local document against its contract. Nothing is stored and nothing is fetched."""
    ctx.require("ai.inventory.write")
    _integrations_on(ctx)
    return _run(integrations.read, body, ctx.tenant["slug"])


@router.get("/ai/integrations/aegis-t2a/proposals/{plan_id}")
def proposal_document(plan_id: uuid.UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    """One plan as an inert document: no credential, no endpoint, nothing sent. The plan is not changed."""
    ctx.require("tenant.read")
    _integrations_on(ctx)
    return _run(integrations.export_proposal, ctx.conn, ctx.tenant["slug"], str(plan_id))
