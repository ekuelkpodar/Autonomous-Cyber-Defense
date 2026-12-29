"""AI data security API: document access rules, retrieval checks, memory revisions, AI components, vendor view.

Metadata only. No route here returns or accepts a document body, a memory text, a prompt or a model file.
"""
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from pydantic import ValidationError

from apps.api.deps import ApiError, Ctx, get_ctx, paginate
from packages.aigov import cloud, datasec, mlbom, service, spdx_ai, supply
from packages.aigov import export as ai_export
from packages.aigov.contracts import (
    AiExportIn,
    AiReviewDecision,
    CloudExportIn,
    CloudLinkIn,
    ComponentApproval,
    ComponentImport,
    DocumentImport,
    MemoryProposalIn,
    MemoryRollbackIn,
    MlBomIn,
    RetrievalCheckIn,
)
from packages.connectors.sbom import SbomError
from packages.core import telemetry
from packages.core.db import plain

router = APIRouter(tags=["ai-data-security"])


def _run(fn, *a, **kw):
    try:
        return plain(fn(*a, **kw))
    except service.AiError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.post("/ai/documents", status_code=201)
def import_documents(body: DocumentImport, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    return datasec.import_documents(ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.get("/ai/documents")
def list_documents(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 100, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM ai_documents WHERE true", {}, limit, cursor)


@router.post("/ai/documents/{external_id}/revoke")
def revoke_document(external_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    out = datasec.revoke_document(ctx.conn, ctx.tenant_id, ctx.user_id, external_id[:200])
    if out["revoked_versions"] == 0:
        raise ApiError(404, "not_found", "No active version of this document.")
    return out


@router.post("/ai/retrieval/checks")
def retrieval_check(body: RetrievalCheckIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Before retrieval. A refusal has one reason whatever its cause, so it discloses nothing about the document."""
    ctx.require("ai.propose")
    return _run(datasec.check_retrieval, ctx.conn, ctx.tenant_id, ctx.user_id, ctx.settings.ai_gateway_mode, body)


@router.post("/ai/retrieval/checks/{check_id}/render")
def retrieval_render(check_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Before results are shown: the same documents are checked again as they stand now."""
    ctx.require("ai.propose")
    return _run(datasec.check_render, ctx.conn, ctx.tenant_id, ctx.user_id, ctx.settings.ai_gateway_mode, check_id[:64])


@router.get("/ai/retrieval/checks")
def list_checks(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    """For analysts of this tenant: includes the internal reason each document was withheld."""
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM ai_retrieval_checks WHERE true", {}, limit, cursor)


@router.post("/ai/memory/proposals", status_code=201)
def memory_propose(body: MemoryProposalIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.propose")
    return _run(datasec.propose_memory, ctx.conn, ctx.tenant_id, ctx.user_id, ctx.settings.ai_gateway_mode, body)


@router.get("/ai/memory")
def memory_list(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT *, (expires_at <= now()) AS expired FROM ai_memory_revisions WHERE true", {}, limit, cursor)


@router.get("/ai/memory/read")
def memory_read(ctx: Ctx = Depends(get_ctx, scope="function"), subject_ref: str = Query(min_length=1, max_length=200),
                task_ref: str = Query(min_length=1, max_length=200)):
    ctx.require("tenant.read")
    return plain(datasec.read_memory(ctx.conn, subject_ref, task_ref))


@router.post("/ai/memory/revisions/{revision_id}/decision")
def memory_review(revision_id: str, body: AiReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.review")
    return _run(datasec.review_memory, ctx.conn, ctx.tenant_id, ctx.user_id, revision_id[:64], body.decision, body.expected_version)


@router.post("/ai/memory/revisions/{revision_id}/revoke")
def memory_revoke(revision_id: str, body: AiReviewDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.review")
    return _run(datasec.review_memory, ctx.conn, ctx.tenant_id, ctx.user_id, revision_id[:64], "revoke", body.expected_version)


@router.post("/ai/memory/restore", status_code=201)
def memory_restore(body: MemoryRollbackIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.review")
    return _run(datasec.rollback_memory, ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.post("/ai/supply-chain/components", status_code=201)
def components_import(body: ComponentImport, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    return supply.import_components(ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.post("/ai/supply-chain/ml-bom", status_code=201)
def ml_bom_import(body: MlBomIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record the machine-learning components an operator-supplied CycloneDX document lists. Each is pending and its
    digest is the document's statement. The document itself is not stored."""
    ctx.require("ai.inventory.write")
    try:
        read = mlbom.read(body.document)
    except SbomError as e:
        raise ApiError(422, "not_an_ml_bom", str(e)) from None
    except (TypeError, AttributeError, KeyError):
        raise ApiError(422, "not_an_ml_bom", "A field of the document has a type the format does not allow.") from None
    if not read["components"]:
        raise ApiError(422, "nothing_usable", "The document lists no machine-learning component that can be recorded.",
                       details={"rejected": read["rejected"], "ignored_not_ml": read["ignored_not_ml"]})
    try:
        components = ComponentImport.model_validate({"data_label": body.data_label, "components": read.pop("components")})
    except ValidationError:
        raise ApiError(422, "not_an_ml_bom", "A component in the document does not fit the component record.") from None
    return {"recorded": supply.import_components(ctx.conn, ctx.tenant_id, ctx.user_id, components), **read}


@router.post("/ai/supply-chain/spdx-ai", status_code=201)
def spdx_ai_import(body: MlBomIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record the AI and dataset packages an operator-supplied SPDX 3.0.1 JSON-LD document lists. Each is pending and
    its digest is the document's statement. The document is not validated against the schema and is not stored."""
    ctx.require("ai.inventory.write")
    try:
        read = spdx_ai.read(body.document)
    except SbomError as e:
        raise ApiError(422, "not_an_spdx_ai_document", str(e)) from None
    except (TypeError, AttributeError, KeyError):
        raise ApiError(422, "not_an_spdx_ai_document", "A field of the document has a type the format does not allow.") from None
    if not read["components"]:
        raise ApiError(422, "nothing_usable", "The document lists no AI or dataset package that can be recorded.",
                       details={"rejected": read["rejected"], "ignored_not_ai": read["ignored_not_ai"]})
    try:
        components = ComponentImport.model_validate({"data_label": body.data_label, "components": read.pop("components")})
    except ValidationError:
        raise ApiError(422, "not_an_spdx_ai_document", "A package in the document does not fit the component record.") from None
    return {"recorded": supply.import_components(ctx.conn, ctx.tenant_id, ctx.user_id, components), **read}


@router.get("/ai/documents/{external_id}/history")
def document_history(external_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """How the document's access rule changed and which recorded checks named it. A check is not a read."""
    ctx.require("tenant.read")
    out = datasec.document_history(ctx.conn, external_id[:200])
    if out is None:
        raise ApiError(404, "not_found", "Document not found.")
    return plain(out)


@router.get("/ai/supply-chain")
def supply_view(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return plain(supply.view(ctx.conn))


@router.post("/ai/supply-chain/components/{component_id}/approval")
def component_approval(component_id: str, body: ComponentApproval, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.review")
    return _run(supply.decide_approval, ctx.conn, ctx.tenant_id, ctx.user_id, component_id[:64], body)


@router.get("/ai/vendors")
def vendor_view(ctx: Ctx = Depends(get_ctx, scope="function"), hours: int = Query(168, ge=1, le=720),
                limit: int = Query(supply.VENDOR_SHOWN, ge=1, le=supply.VENDOR_AGENTS)):
    """Approved deployments against what collectors reported. Each list holds at most ``limit`` entries; ``totals`` says how many there are."""
    ctx.require("tenant.read")
    return plain(supply.vendors(ctx.conn, hours, limit=limit))


@router.post("/ai/cloud/exports", status_code=201)
def cloud_export_import(body: CloudExportIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record the resource identifiers an operator-supplied cloud listing contains. Nothing is fetched and no cloud
    account is connected; the file is not stored. Only identifier, account, type, region and the named owner tag are kept."""
    ctx.require("ai.inventory.write")
    try:
        out = cloud.import_export(ctx.conn, ctx.tenant_id, ctx.user_id, fmt=body.format, document=body.document,
                                  exported_at=body.exported_at, data_label=body.data_label, owner_tag=body.owner_tag)
    except cloud.CloudExportError as e:
        raise ApiError(422, "not_a_cloud_export", str(e)) from None
    return plain(out)


@router.get("/ai/cloud")
def cloud_view(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Accounts and counts from imported cloud listings, with the age of each account's newest export. An inventory, not coverage."""
    ctx.require("tenant.read")
    return plain(cloud.view(ctx.conn))


@router.get("/ai/cloud/resources")
def cloud_resources(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                    provider: str | None = None, account: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, f"""SELECT id, created_at, provider, account_ref, resource_id, resource_type, region, owner, data_label,
                                         first_exported_at, last_exported_at, {cloud.AI_MATCH} AS type_on_ai_list,
                                         last_exported_at < (SELECT max(o.last_exported_at) FROM ai_cloud_resources o
                                                             WHERE o.provider = ai_cloud_resources.provider
                                                               AND o.account_ref = ai_cloud_resources.account_ref) AS not_in_newest_export
                                  FROM ai_cloud_resources
                                  WHERE (CAST(:p AS text) IS NULL OR provider = :p) AND (CAST(:a AS text) IS NULL OR account_ref = :a)""",  # noqa: S608
                    {"p": provider, "a": account[:200] if account else None}, limit, cursor)


def _link(fn, *a, **kw):
    try:
        return plain(fn(*a, **kw))
    except cloud.CloudLinkError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.get("/ai/cloud/links")
def cloud_links(ctx: Ctx = Depends(get_ctx, scope="function"), resource_id: UUID | None = None, agent_id: UUID | None = None):
    """Links a person declared between an agent and a listed cloud resource. Declared, never observed."""
    ctx.require("tenant.read")
    return plain(cloud.links(ctx.conn, resource_id=str(resource_id) if resource_id else None, agent_id=str(agent_id) if agent_id else None))


@router.post("/ai/cloud/links", status_code=201)
def cloud_link_declare(body: CloudLinkIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record a person's statement that an agent runs on, or uses, a listed cloud resource. Nothing is checked against the cloud."""
    ctx.require("ai.inventory.write")
    return _link(cloud.declare_link, ctx.conn, ctx.tenant_id, ctx.user_id, resource_id=str(body.resource_id), agent_id=str(body.agent_id),
                 relation=body.relation)


@router.post("/ai/cloud/links/{link_id}/withdraw")
def cloud_link_withdraw(link_id: UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("ai.inventory.write")
    return _link(cloud.withdraw_link, ctx.conn, ctx.tenant_id, ctx.user_id, str(link_id))


# ---- export of AI records, and its history -----------------------------------------------------------------------
@router.post("/ai/exports", status_code=201)
def create_ai_export(body: AiExportIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Make a bundle of the tenant's AI records: files, a manifest of their hashes and an HMAC over the manifest.
    Bounded (a window and a row limit per file); `scope` says what each file holds and what was cut or left out."""
    ctx.require("export.create")
    try:
        out = ai_export.export_ai(ctx.conn, ctx.tenant_id, ctx.tenant["slug"], ctx.user_id, ctx.settings.artifacts_dir,
                                  ctx.settings.export_signing_key, days=body.days)
    except Exception:
        telemetry.count("acip.exports", outcome="failed")
        raise
    telemetry.count("acip.exports", outcome="created")
    out.pop("path")
    return plain(out)


@router.get("/ai/exports")
def list_ai_exports(ctx: Ctx = Depends(get_ctx, scope="function")):
    """AI exports that are stored now, newest first, with who made each, its window and whether its file is still held."""
    ctx.require("export.create")
    return plain(ai_export.history(ctx.conn))
