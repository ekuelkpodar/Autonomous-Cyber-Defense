"""Machine credentials (owner decision D-13): a collector's registered public key, and signed AI event batches.

The intake route is the only route that is not called by a signed-in person. It is authenticated by the batch
signature itself, opens the tenant connection for the tenant the caller named, and finds the credential under RLS.
It answers with counts only: a machine credential reads nothing.
"""
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from apps.api.deps import ApiError, Ctx, get_ctx
from apps.api.settings import Settings, get_settings
from packages.aigov import intake, machine, service
from packages.aigov.contracts import AiIntakeSettingsIn, MachineCredentialIn
from packages.core.db import get_engine, plain, tenant_conn

router = APIRouter(tags=["machine-credentials"])


def _fail(e: machine.MachineError) -> ApiError:
    return ApiError(e.status, e.code, e.message)


@router.get("/machine-credentials")
def list_credentials(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Registered public keys with their state. A public key is not a secret; the list holds its digest only."""
    ctx.require("tenant.read")
    return plain(machine.credentials(ctx.conn))


@router.post("/machine-credentials", status_code=201)
def register_credential(body: MachineCredentialIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Register a collector's Ed25519 public key. The key pair is made by the operator; the private key is never sent here."""
    ctx.require("machine_credential.manage")
    try:
        return plain(machine.register(ctx.conn, ctx.tenant_id, ctx.user_id, body.name, body.public_key, body.kind, body.agent_ref))
    except machine.MachineError as e:
        raise _fail(e) from None


@router.get("/ai/events/intake-settings")
def intake_settings(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Whether this tenant refuses unsigned AI event batches, and how many collector keys are active."""
    ctx.require("tenant.read")
    return plain(intake.get_settings(ctx.conn))


@router.put("/ai/events/intake-settings")
def intake_settings_put(body: AiIntakeSettingsIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Refuse or accept unsigned AI event batches for this tenant from now on. Stored events are not affected."""
    ctx.require("machine_credential.manage")
    try:
        return plain(intake.put_settings(ctx.conn, ctx.tenant_id, ctx.user_id, body.require_signed_batches, body.expected_version))
    except intake.SettingsConflict:
        raise ApiError(409, "conflict", "The setting changed since it was read. Read it again.") from None


@router.post("/machine-credentials/{credential_id}/revoke")
def revoke_credential(credential_id: UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("machine_credential.manage")
    try:
        return plain(machine.revoke(ctx.conn, ctx.tenant_id, ctx.user_id, str(credential_id)))
    except machine.MachineError as e:
        raise _fail(e) from None


@router.get("/ai/events/signed-batches")
def list_signed_batches(ctx: Ctx = Depends(get_ctx, scope="function")):
    """The newest signed batches that were accepted, with their counts."""
    ctx.require("tenant.read")
    return plain(machine.batches(ctx.conn))


def signed_headers(request: Request) -> machine.Signed:
    """Headers and stated time are checked first: a request that fails here costs no body read and no connection."""
    try:
        return machine.parse_headers(request.headers)
    except machine.MachineError as e:
        raise _fail(e) from None


async def raw_body(request: Request, _checked: machine.Signed = Depends(signed_headers),
                   settings: Settings = Depends(get_settings)) -> bytes:
    """The exact bytes sent, which is what was signed. Bounded here too, for a body sent without a length."""
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > settings.max_request_bytes:
            raise ApiError(413, "payload_too_large", "Request body is too large.")
        chunks.append(chunk)
    return b"".join(chunks)


@router.post("/ai/events/signed-batches", status_code=201)
def import_signed_batch(signed: machine.Signed = Depends(signed_headers), body: bytes = Depends(raw_body),
                        settings: Settings = Depends(get_settings)):
    """Accept one batch of AI events signed with a registered machine key. Headers: X-ACIP-Tenant, X-ACIP-Credential,
    X-ACIP-Sent-At, X-ACIP-Signature. The body is the same JSON as POST /ai/events/batches."""
    try:
        # The transaction ends when this block does, before the response is sent. A refusal that was recorded is
        # returned, not raised, so its audit entry is kept.
        with tenant_conn(get_engine(settings.database_url), signed.tenant_id) as conn:
            result = machine.accept_batch(conn, signed, body)
    except machine.MachineError as e:
        raise _fail(e) from None
    if "refused" in result:
        raise _fail(result["refused"])
    return result


def signed_decision_headers(request: Request) -> machine.Signed:
    try:
        return machine.parse_headers(request.headers, kind="ai_signed_decision")
    except machine.MachineError as e:
        raise _fail(e) from None


async def raw_decision_body(request: Request, _checked: machine.Signed = Depends(signed_decision_headers),
                            settings: Settings = Depends(get_settings)) -> bytes:
    return await raw_body(request, _checked, settings)


@router.post("/ai/decisions/signed")
def decide_signed_proposal(signed: machine.Signed = Depends(signed_decision_headers), body: bytes = Depends(raw_decision_body),
                           settings: Settings = Depends(get_settings)):
    """Decide one request an agent runtime signed with its registered machine key. Same four headers as the signed
    batch intake; the body is the same JSON as POST /ai/decisions. The credential is bound to one agent. The answer is
    the decision only. A decision permits nothing outside this application."""
    try:
        with tenant_conn(get_engine(settings.database_url), signed.tenant_id, defer_audit=True) as conn:
            result = machine.accept_decision(conn, signed, body, settings.ai_gateway_mode)
    except machine.MachineError as e:
        raise _fail(e) from None
    except service.AiError as e:
        raise ApiError(e.status, e.code, e.message) from None
    except service.AiUnavailable:
        # Not a deny: nothing was evaluated, and the caller must not treat this as permission.
        return JSONResponse({"outcome": "UNAVAILABLE", "reason_codes": ["facts_unavailable"], "local_effect": None,
                             "what_happened": "not evaluated; nothing ran"}, status_code=503)
    if "refused" in result:
        raise _fail(result["refused"])
    return plain(result)
