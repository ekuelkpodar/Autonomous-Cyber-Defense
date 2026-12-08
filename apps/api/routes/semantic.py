"""Ontology catalogue, semantic mapping, and tenant-scoped RDF export and validation.

Everything here reads, except queuing a background validation of the caller's own tenant. No endpoint
accepts RDF, SPARQL or a query of any kind from the caller.
"""
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends
from fastapi.responses import Response

from apps.api.deps import ApiError, Ctx, get_ctx
from packages.core.audit import audit
from packages.semantic import export as sem
from packages.semantic import jobs, mapping, registry

router = APIRouter(tags=["semantic"])
ONTOLOGY_NOTE = ("These modules are drafts written for this platform and tested against its own data. They have not been "
                 "reviewed by an ontologist or used by another system, and the namespace is a placeholder.")


@router.get("/ontologies")
def ontologies(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return {"items": registry.summary(), "namespace_base": registry.NS_BASE, "note": ONTOLOGY_NOTE}


@router.get("/ontologies/{module_id}")
def ontology(module_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    d = registry.describe(module_id)
    if d is None:
        raise ApiError(404, "not_found", "Ontology module not found.")
    return d


@router.get("/semantic/mappings")
def mappings(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return mapping.describe()


def _graph(ctx: Ctx):
    try:
        return sem.build_graph(ctx.conn, ctx.tenant, max_per_kind=sem.MAX_ENTITIES_PER_KIND)
    except sem.ExportTooLarge as e:
        raise ApiError(413, "export_too_large",
                       f"This tenant has more than {e.limit} {e.kind} records, which is over the limit for a request. "
                       "An operator can run scripts/rdf_export.py instead.", {"kind": e.kind, "limit": e.limit}) from e


@router.get("/semantic/validate")
def validate(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Build this tenant's RDF view and check it against the shipped shapes. Not validated is not conforming."""
    ctx.require("tenant.read")
    g, stats = _graph(ctx)
    return {**stats, **sem.validate_graph(g), "checked_at": datetime.now(UTC).isoformat(timespec="seconds"), "note": sem.NOTE}


@router.get("/semantic/summary")
def summary(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    _, stats = _graph(ctx)
    return {**stats, "formats": sorted(sem.FORMATS), "note": sem.NOTE}


@router.get("/semantic/export")
def export(format: str = "turtle", ctx: Ctx = Depends(get_ctx, scope="function")):  # noqa: A002 - the query parameter is "format"
    """This tenant's records as RDF. The content hash is over sorted N-Triples, so it is the same for every format."""
    ctx.require("export.create")
    if format not in sem.FORMATS:
        raise ApiError(422, "unknown_format", "Format must be one of: " + ", ".join(sorted(sem.FORMATS)) + ".")
    g, stats = _graph(ctx)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="semantic.export", object_type="tenant",
          object_id=ctx.tenant_id, reason=f"{format}, {stats['triples']} triples", after={"sha256": stats["content_sha256"]},
          correlation_id=ctx.request_id)
    ext = {"turtle": "ttl", "json-ld": "jsonld", "nt": "nt"}[format]
    return Response(sem.serialize(g, format), media_type=sem.FORMATS[format], headers={
        "Content-Disposition": f'attachment; filename="acip-{ctx.tenant["slug"]}.{ext}"',
        "X-ACIP-Content-SHA256": stats["content_sha256"], "X-ACIP-Triples": str(stats["triples"]),
        "X-ACIP-Mapping-Version": stats["mapping_version"]})


@router.post("/semantic/validations", status_code=202)
def request_validation(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Queue a validation of this tenant's whole RDF view in the worker. One waits at a time; asking again returns it."""
    ctx.require("export.create")              # the same people who may take the RDF out may ask for it to be checked
    job, created = jobs.request(ctx.conn, ctx.tenant_id, ctx.user_id)
    if created:
        audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="semantic.validation.request",
              object_type="semantic_validation", object_id=str(job["id"]), correlation_id=ctx.request_id)
    return {**job, "created": created, "note": jobs.NOTE}


@router.get("/semantic/validations")
def list_validations(limit: int = 20, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return {"items": jobs.recent(ctx.conn, limit), "note": jobs.NOTE, "limit_triples": jobs.MAX_JOB_TRIPLES}


@router.get("/semantic/validations/{job_id}")
def get_validation(job_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    try:
        found = jobs.get(ctx.conn, str(uuid.UUID(job_id)))
    except ValueError:
        found = None
    if found is None:
        raise ApiError(404, "not_found", "Validation job not found.")
    return {**found, "note": jobs.NOTE}
