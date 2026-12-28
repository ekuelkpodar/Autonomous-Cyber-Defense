"""Request context, authentication, authorization and pagination helpers."""
import base64
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import Depends, Request
from sqlalchemy import Connection, text

from apps.api.settings import Settings, get_settings
from packages.core.audit import audit
from packages.core.db import get_engine, one, rows, tenant_conn
from packages.policy.engine import POLICY_VERSION, authorize


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None,
                 audit_entry: dict[str, Any] | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details
        self.audit_entry = audit_entry


@dataclass
class Ctx:
    conn: Connection
    tenant_id: str
    tenant: dict[str, Any]
    user_id: str
    role: str
    request_id: str
    settings: Settings

    def require(self, permission: str) -> None:
        d = authorize(self.role, permission)
        if not d.allow:
            raise ApiError(403, "forbidden", "You do not have permission to perform this action.",
                           audit_entry={"tenant_id": self.tenant_id, "actor_id": self.user_id,
                                        "action": f"authz.{permission}", "object_type": "permission",
                                        "decision": "deny", "reason": d.reason,
                                        "policy_version": POLICY_VERSION, "correlation_id": self.request_id})


def issue_token(settings: Settings, user_id: str, tenant_id: str, token_version: int) -> str:
    now = datetime.now(UTC)
    return jwt.encode({"sub": user_id, "tid": tenant_id, "tv": token_version, "iat": now,
                       "exp": now + timedelta(minutes=settings.token_ttl_minutes), "jti": str(uuid.uuid4())},
                      settings.jwt_secret, algorithm="HS256")


def get_ctx(request: Request, settings: Settings = Depends(get_settings)) -> Iterator[Ctx]:
    """Authenticated request context with one tenant-scoped transaction.

    Always declare it as ``Depends(get_ctx, scope="function")``: the transaction then commits when the
    route function returns, before the response is sent. With the default scope the commit happens
    after the client already has its answer, and its next request can miss what it just wrote.
    A test checks every route."""
    unauth = ApiError(401, "unauthenticated", "Authentication is required.")
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        raise unauth
    try:
        claims = jwt.decode(header[7:], settings.jwt_secret, algorithms=["HS256"],
                            options={"require": ["sub", "tid", "tv", "exp"]})
        tenant_id, user_id = str(uuid.UUID(claims["tid"])), str(uuid.UUID(claims["sub"]))
    except (jwt.PyJWTError, ValueError, KeyError):
        raise unauth from None
    engine = get_engine(settings.database_url)
    try:
        # Audit entries of the request are appended together just before the commit (packages/core/audit.py).
        with tenant_conn(engine, tenant_id, defer_audit=True) as conn:
            # Role and status are read from the database on every request, so role changes and
            # revocation (token_version bump) take effect immediately.
            user = one(conn, "SELECT id, role, status, token_version FROM users WHERE id = :u", u=user_id)
            tenant = one(conn, "SELECT id, slug, name, sector, policy_profile, emergency_stop, is_demo FROM tenants")
            if not user or not tenant or user["status"] != "active" or user["token_version"] != claims["tv"]:
                raise unauth
            request.state.rate_key = user_id
            yield Ctx(conn, tenant_id, tenant, user_id, user["role"], request.state.request_id, settings)
    except ApiError as e:
        if e.audit_entry:  # denied requests are audited in their own transaction after rollback
            with tenant_conn(engine, tenant_id) as c2:
                audit(c2, **e.audit_entry)
        raise


def encode_cursor(row: dict[str, Any], col: str) -> str:
    return base64.urlsafe_b64encode(json.dumps([row[col].isoformat(), str(row["id"])]).encode()).decode()


# Rows one text-search request reads. Under row-level security a word match cannot use an index, so without a
# bound a search with few matches reads the whole table of the tenant.
SEARCH_WINDOW = 50_000


def paginate(conn: Connection, sql: str, params: dict[str, Any], limit: int, cursor: str | None,
             col: str = "created_at", alias: str = "", scan: str | None = None,
             page_of: str | None = None, page_where: str = "true") -> dict[str, Any]:
    """Keyset pagination on (col DESC, id DESC). ``sql`` must end in a WHERE clause.

    With ``scan`` (a table name from the route, never from the caller) ``sql`` reads that table as ``{src}`` and the
    request looks at no more than SEARCH_WINDOW of its rows, newest first from the cursor on. When the window ends
    before a page is full the response says so and its cursor continues from the end of the window, so nothing
    is unreachable and nothing is reported as absent that was only not looked at.

    With ``page_of`` (a table name from the route) ``sql`` reads that table as ``{page}`` and the page is cut
    from it first, by ``page_where`` (constant text over that table's own columns), before anything is joined.
    Use it when every join adds at most one row per record: the joins then cost a page, not the tenant."""
    limit = max(1, min(limit, 200))
    p = dict(params)
    a = f"{alias}." if alias else ""
    window = ""
    if scan:
        after = ""
        if cursor:
            after = f" WHERE ({col}, id) < (:_cts, CAST(:_cid AS uuid))"
        window = f"(SELECT * FROM {scan}{after} ORDER BY {col} DESC, id DESC LIMIT {SEARCH_WINDOW})"
        sql = sql.replace("{src}", window)
    if page_of:
        after = f" AND ({col}, id) < (:_cts, CAST(:_cid AS uuid))" if cursor else ""
        sql = sql.replace("{page}", f"(SELECT * FROM {page_of} WHERE ({page_where}){after} "
                                    f"ORDER BY {col} DESC, id DESC LIMIT :_lim)")
    if cursor:
        try:
            ts, cid = json.loads(base64.urlsafe_b64decode(cursor.encode()))
            p["_cts"], p["_cid"] = datetime.fromisoformat(ts), str(uuid.UUID(cid))
        except Exception:  # noqa: BLE001
            raise ApiError(400, "invalid_cursor", "The pagination cursor is not valid.") from None
        sql += f" AND ({a}{col}, {a}id) < (:_cts, CAST(:_cid AS uuid))"
    sql += f" ORDER BY {a}{col} DESC, {a}id DESC LIMIT :_lim"
    p["_lim"] = limit + 1
    items = [dict(r) for r in conn.execute(text(sql), p).mappings().all()]
    more = len(items) > limit
    items = items[:limit]
    out = {"items": items, "next_cursor": encode_cursor(items[-1], col) if more and items else None}
    if scan:
        out["search"] = {"window": SEARCH_WINDOW, "complete": True}
        if not more:                       # the window ended first: was it the end of the table, or only of the window?
            end = conn.execute(text(f"WITH w AS {window} SELECT (SELECT count(*) FROM w) AS n, {col}, id FROM w "
                                    f"ORDER BY {col}, id LIMIT 1"), {k: v for k, v in p.items() if k in ("_cts", "_cid")}).mappings().first()
            if end and end["n"] == SEARCH_WINDOW:
                out["next_cursor"] = encode_cursor(dict(end), col)
                out["search"] = {"window": SEARCH_WINDOW, "complete": False,
                                 "note": f"Searched {SEARCH_WINDOW:,} records from this position, newest first. Older records were not "
                                         "searched; continue with next_cursor."}
    return out


def get_or_404(conn: Connection, table: str, object_id: str, what: str) -> dict[str, Any]:
    """Fetch by id within the tenant scope. A missing row and another tenant's row are
    indistinguishable to the caller (non-disclosure: always 404)."""
    try:
        oid = str(uuid.UUID(object_id))
    except ValueError:
        raise ApiError(404, "not_found", f"{what} not found.") from None
    r = rows(conn, f"SELECT * FROM {table} WHERE id = CAST(:i AS uuid)", i=oid)
    if not r:
        raise ApiError(404, "not_found", f"{what} not found.")
    return r[0]
