"""Structural analysis of the tenant's declared dependency network. Reads only; nothing is stored."""
from fastapi import APIRouter, Depends, Query

from apps.api.deps import ApiError, Ctx, get_ctx
from packages.network_science import metrics, snapshot
from packages.risk import exposure

router = APIRouter(tags=["network"])


def too_large(e: snapshot.SnapshotTooLarge) -> ApiError:
    return ApiError(413, "network_too_large",
                    f"This tenant's dependency network has more than {e.limit} {e.what}, which is over the limit for a "
                    "request. Nothing was computed.", {"what": e.what, "limit": e.limit})


@router.get("/exposure/services")
def exposure_by_service(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Open findings per business service, on the assets it declares and on those it rests on through declared dependencies."""
    ctx.require("tenant.read")
    try:
        return exposure.service_exposure(ctx.conn)
    except snapshot.SnapshotTooLarge as e:
        raise too_large(e) from e


@router.get("/network/measures")
def measures(ctx: Ctx = Depends(get_ctx, scope="function")):
    """What each measure is, how it is computed and where it stops."""
    ctx.require("reference.read")
    return {"items": [m.declaration() for m in metrics.MEASURES], "analysis_version": metrics.ANALYSIS_VERSION,
            "limits": {"max_nodes": snapshot.MAX_NODES, "max_edges": snapshot.MAX_EDGES, "max_top": metrics.MAX_TOP},
            "caution": metrics.CAUTION}


@router.get("/network/analysis")
def analysis(top: int = Query(20, ge=1, le=metrics.MAX_TOP), measure: list[str] | None = Query(None),
             ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    unknown = sorted(set(measure or []) - set(metrics.BY_ID))
    if unknown:
        raise ApiError(422, "unknown_measure", "Unknown measure.", {"unknown": unknown[:10], "known": sorted(metrics.BY_ID)})
    try:
        snap = snapshot.load(ctx.conn, max_nodes=snapshot.MAX_NODES, max_edges=snapshot.MAX_EDGES)
    except snapshot.SnapshotTooLarge as e:
        raise ApiError(413, "network_too_large",
                       f"This tenant's dependency network has more than {e.limit} {e.what}, which is over the limit for a "
                       "request. Nothing was computed.", {"what": e.what, "limit": e.limit}) from e
    return metrics.analyse(snap, top=top, only=measure)
