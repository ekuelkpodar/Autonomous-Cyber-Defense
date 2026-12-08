from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from apps.api.deps import ApiError, Ctx, get_ctx, issue_token
from apps.api.settings import Settings, get_settings
from packages.core import retention
from packages.core.audit import audit
from packages.core.db import execute, get_engine, one, rows
from packages.domain.contracts import LegalHold, RetentionSettings

router = APIRouter(tags=["auth"])


class DevLogin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant: str = Field(max_length=100)
    email: str = Field(max_length=200)


@router.post("/auth/dev-login")
def dev_login(body: DevLogin, settings: Settings = Depends(get_settings)):
    """Local development identity only. Refused in production; deployment uses OIDC (planned, P3)."""
    if not settings.dev_auth_enabled or settings.env == "production":
        raise ApiError(404, "not_found", "Not found.")
    with get_engine(settings.database_url).begin() as conn:
        u = conn.execute(text("SELECT * FROM auth_lookup_user(:s, :e)"), {"s": body.tenant, "e": body.email}).mappings().first()
    if not u or u["status"] != "active":
        raise ApiError(401, "unauthenticated", "Unknown development identity.")
    return {"token": issue_token(settings, str(u["user_id"]), str(u["tenant_id"]), u["token_version"]),
            "token_type": "bearer", "role": u["role"]}


@router.get("/auth/me")
def me(ctx: Ctx = Depends(get_ctx, scope="function")):
    u = one(ctx.conn, "SELECT id, email, display_name, role FROM users WHERE id = :u", u=ctx.user_id)
    return {"user": u, "tenant": ctx.tenant, "environment": ctx.settings.env}


@router.post("/auth/revoke-tokens")
def revoke(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Invalidate every token issued to the caller."""
    execute(ctx.conn, "UPDATE users SET token_version = token_version + 1, updated_at = now() WHERE id = :u", u=ctx.user_id)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="auth.revoke_tokens", object_type="user",
          object_id=ctx.user_id, correlation_id=ctx.request_id)
    return {"revoked": True}


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["viewer", "analyst", "approver", "auditor", "tenant_admin"] | None = None
    status: Literal["active", "disabled"] | None = None


@router.get("/admin/users")
def list_users(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    return {"items": rows(ctx.conn, "SELECT id, email, display_name, role, status FROM users ORDER BY email")}


@router.patch("/admin/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    before = one(ctx.conn, "SELECT id, role, status FROM users WHERE id::text = :u", u=user_id)
    if not before:
        raise ApiError(404, "not_found", "User not found.")
    after = one(ctx.conn, """UPDATE users SET role = coalesce(:r, role), status = coalesce(:s, status),
                               token_version = token_version + 1, updated_at = now(), version = version + 1
                             WHERE id = :u RETURNING id, email, role, status""",
                u=before["id"], r=body.role, s=body.status)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="user.update", object_type="user",
          object_id=user_id, before={"role": before["role"], "status": before["status"]},
          after={"role": after["role"], "status": after["status"]}, correlation_id=ctx.request_id)
    return after


class EmergencyStop(BaseModel):
    model_config = ConfigDict(extra="forbid")
    active: bool


RETENTION_NOTE = ("Nothing is deleted until a period is set, and then only by the retention job, never by a request. "
                  "Events an alert was built on, unresolved quarantine records and the audit log are never deleted by it. "
                  "While a legal hold is in place nothing is deleted at all.")
SCHEDULE_NOTE = {"daily": "The worker applies the periods once a day.",
                 "off": "The platform does not schedule the job: the operator runs scripts/retention.py --apply."}


def _retention_view(ctx: Ctx, settings: dict) -> dict:
    return {**settings, "minimum_days": retention.MIN_DAYS, "note": RETENTION_NOTE,
            "schedule": ctx.settings.retention_schedule, "schedule_note": SCHEDULE_NOTE[ctx.settings.retention_schedule]}


@router.get("/admin/retention")
def retention_get(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return _retention_view(ctx, retention.get_settings(ctx.conn))


@router.put("/admin/retention/legal-hold")
def retention_legal_hold(body: LegalHold, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Place or release the tenant's legal hold. While it is in place the retention job deletes nothing."""
    ctx.require("tenant.admin")
    try:
        after = retention.set_legal_hold(ctx.conn, ctx.tenant_id, ctx.user_id, body.active, body.reason)
    except ValueError as e:
        raise ApiError(409, "conflict", str(e)) from None
    return _retention_view(ctx, after)


@router.put("/admin/retention")
def retention_put(body: RetentionSettings, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    before = retention.get_settings(ctx.conn)
    after = retention.set_settings(ctx.conn, ctx.tenant_id, ctx.user_id, body.model_dump())
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="retention.settings", object_type="tenant",
          object_id=ctx.tenant_id, before={k: before[k] for k in retention.FIELDS},
          after={k: after[k] for k in retention.FIELDS}, correlation_id=ctx.request_id)
    return _retention_view(ctx, after)


@router.get("/admin/retention/preview")
def retention_preview(ctx: Ctx = Depends(get_ctx, scope="function")):
    """What the retention job would delete now. A dry run: nothing is deleted from a request."""
    ctx.require("tenant.admin")
    report = retention.run_retention(ctx.conn, ctx.tenant_id, apply=False, max_rows=10_000)
    report.pop("files")
    return report


@router.post("/admin/emergency-stop")
def emergency_stop(body: EmergencyStop, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    execute(ctx.conn, "UPDATE tenants SET emergency_stop = :a, updated_at = now(), version = version + 1", a=body.active)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="tenant.emergency_stop",
          object_type="tenant", object_id=ctx.tenant_id, after={"active": body.active}, correlation_id=ctx.request_id)
    return {"emergency_stop": body.active}
