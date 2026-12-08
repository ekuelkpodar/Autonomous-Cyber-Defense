"""Controls, obligations, evidence review and the compliance export (capabilities 081-083)."""
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from apps.api.deps import ApiError, Ctx, get_ctx, get_or_404
from packages.compliance import service as svc
from packages.compliance.status import STATES
from packages.core.db import plain
from packages.domain.contracts import (
    ComplianceImport,
    ControlAssets,
    ControlCountermeasureLink,
    ControlEvidenceLink,
    ControlExceptionCreate,
    ObligationReview,
    ReviewDecision,
)

router = APIRouter(tags=["compliance"])


@router.post("/imports/compliance", status_code=201)
def import_compliance(body: ComplianceImport, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    return svc.import_catalog(ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.get("/compliance/summary")
def compliance_summary(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return svc.summary(ctx.conn)


@router.get("/controls")
def list_controls(ctx: Ctx = Depends(get_ctx, scope="function"), status: str | None = None, framework: str | None = None):
    ctx.require("tenant.read")
    if status is not None and status not in STATES:
        raise ApiError(422, "validation_error", f"status must be one of: {', '.join(STATES)}.")
    return {"items": svc.list_controls(ctx.conn, status=status, framework=framework), "next_cursor": None}


@router.get("/controls/{control_id}")
def get_control(control_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    get_or_404(ctx.conn, "controls", control_id, "Control")
    return svc.control_detail(ctx.conn, control_id)


@router.post("/controls/{control_id}/evidence", status_code=201)
def link_evidence(control_id: str, body: ControlEvidenceLink, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "controls", control_id, "Control")
    return svc.link_evidence(ctx.conn, ctx.tenant_id, ctx.user_id, control_id, body)


@router.post("/controls/{control_id}/assets")
def set_control_assets(control_id: str, body: ControlAssets, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Replace the set of assets this control applies to. Feeds the risk score's control gap."""
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "controls", control_id, "Control")
    return svc.set_control_assets(ctx.conn, ctx.tenant_id, ctx.user_id, control_id, body.asset_ids)


@router.post("/controls/{control_id}/exceptions", status_code=201)
def request_exception(control_id: str, body: ControlExceptionCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "controls", control_id, "Control")
    return svc.request_exception(ctx.conn, ctx.tenant_id, ctx.user_id, control_id, body)


def _reviewed(item: dict, outcome: str) -> JSONResponse:
    """Refusals are committed (they are audited) and returned as 409 with the outcome."""
    ok = outcome in ("accepted", "rejected")
    return JSONResponse({"outcome": outcome, "item": plain(item)}, status_code=200 if ok else 409)


@router.post("/control-evidence/{link_id}/review")
def review_link(link_id: str, body: ReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "control_evidence", link_id, "Evidence link")
    return _reviewed(*svc.review_link(ctx.conn, ctx.tenant_id, ctx.user_id, link_id, body))


@router.post("/control-exceptions/{exception_id}/review")
def review_exception(exception_id: str, body: ReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "control_exceptions", exception_id, "Exception")
    return _reviewed(*svc.review_exception(ctx.conn, ctx.tenant_id, ctx.user_id, exception_id, body))


@router.post("/controls/{control_id}/countermeasures", status_code=201)
def link_countermeasure(control_id: str, body: ControlCountermeasureLink, ctx: Ctx = Depends(get_ctx, scope="function")):
    """State that this control is meant to implement a D3FEND countermeasure. Counts only after a
    second person accepts it, and never says the countermeasure is in place."""
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "controls", control_id, "Control")
    return svc.link_countermeasure(ctx.conn, ctx.tenant_id, ctx.user_id, control_id, body)


@router.post("/control-countermeasures/{link_id}/review")
def review_countermeasure_link(link_id: str, body: ReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "control_countermeasures", link_id, "Countermeasure link")
    return _reviewed(*svc.review_countermeasure_link(ctx.conn, ctx.tenant_id, ctx.user_id, link_id, body))


@router.post("/control-countermeasures/{link_id}/withdraw")
def withdraw_countermeasure_link(link_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "control_countermeasures", link_id, "Countermeasure link")
    return svc.withdraw_countermeasure_link(ctx.conn, ctx.tenant_id, ctx.user_id, link_id)


@router.get("/obligations")
def list_obligations(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return {"items": svc.list_obligations(ctx.conn), "next_cursor": None}


@router.get("/obligations/{obligation_id}")
def get_obligation(obligation_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    get_or_404(ctx.conn, "obligations", obligation_id, "Obligation")
    return svc.obligation_detail(ctx.conn, obligation_id)


@router.post("/obligations/{obligation_id}/review")
def review_obligation(obligation_id: str, body: ObligationReview, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "obligations", obligation_id, "Obligation")
    return svc.review_obligation(ctx.conn, ctx.tenant_id, ctx.user_id, obligation_id, body)


@router.post("/exports/compliance", status_code=201)
def export_compliance(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("export.create")
    out = svc.export_compliance(ctx.conn, ctx.tenant_id, ctx.tenant["slug"], ctx.user_id,
                                ctx.settings.artifacts_dir, ctx.settings.export_signing_key)
    out.pop("path")
    return out
