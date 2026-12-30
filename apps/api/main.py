"""ACIP API. Read-only with respect to external infrastructure; there is no real-action endpoint."""
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import DataError
from starlette.exceptions import HTTPException as StarletteHTTPException

from apps.api.deps import ApiError
from apps.api.routes import (
    ai,
    ai_containment,
    ai_data,
    ai_graph,
    auth,
    compliance,
    intel,
    inventory,
    machine,
    network,
    operations,
    semantic,
    simulation,
)
from apps.api.settings import get_settings
from packages.core import telemetry
from packages.core.cases import CaseError
from packages.core.db import get_engine
from packages.workflows.plans import PlanError
from workers.outbox import run_forever

log = logging.getLogger("acip.api")
API_PREFIX = "/api/v1"
SIGNED_INTAKE = ("/ai/events/signed-batches", "/ai/decisions/signed")
SPA_ROUTE = "/{path:path}"
# What a browser may load. An API answer is data: nothing. The console: its own files only, so a script or style that
# reached the page some other way would not run, and no other site can frame it.
CSP_API = "default-src 'none'; frame-ancestors 'none'"
# The graph library adds one fixed style rule to the page (its container is positioned); that rule is allowed by its hash.
# Style attributes are allowed, style elements otherwise not. The browser run fails if the console needs anything else.
GRAPH_STYLE = "sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8="
CSP_CONSOLE = "; ".join(("default-src 'self'", "script-src 'self'", f"style-src 'self' '{GRAPH_STYLE}'", "style-src-attr 'unsafe-inline'",
                         "img-src 'self' data:", "connect-src 'self'", "object-src 'none'", "base-uri 'self'", "form-action 'self'",
                         "frame-ancestors 'none'"))
DOCS_PATH = "/api/v1/docs"
WEB_DIST = Path(__file__).resolve().parents[1] / "web" / "dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.assert_safe()
    stop = threading.Event()
    if telemetry.configure_from_settings(settings, "acip-api"):
        telemetry.use_database(get_engine(settings.database_url))
        log.info("telemetry: OTLP export on")
    if settings.inline_worker:
        threading.Thread(target=run_forever, args=(get_engine(settings.database_url), stop, 0.5, settings.retention_schedule == "daily"),
                         daemon=True, name="inline-outbox-worker").start()
    yield
    stop.set()
    telemetry.shutdown()


def error_body(request: Request, code: str, message: str, details=None) -> dict:
    return {"error": {"code": code, "message": message,
                      "request_id": getattr(request.state, "request_id", None), "details": details}}


class BodyLimit:
    """Stops reading a request body at the limit, whatever length it declared or did not declare. A body sent in pieces
    carries no Content-Length, so the check on that header alone let it be read whole."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        seen, over, started = 0, False, False

        async def limited():
            nonlocal seen, over
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.limit:
                    over = True
                    return {"type": "http.disconnect"}       # the handler gets no more of it
            return message

        async def guarded(message):
            nonlocal started
            if over and not started:                         # whatever the handler made of the cut-off body is not sent
                return
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, limited, guarded)
        except Exception:
            if not over or started:
                raise
        if over and not started:
            body = json.dumps({"error": {"code": "payload_too_large", "message": "Request body is too large.",
                                         "request_id": scope.get("state", {}).get("request_id"), "details": None}}).encode()
            await send({"type": "http.response.start", "status": 413,
                        "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="Autonomous Cybersecurity Intelligence Platform (MVP)", version="0.1.0",
                  lifespan=lifespan, openapi_url="/api/v1/openapi.json", docs_url=DOCS_PATH, redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=[o for o in settings.cors_origins.split(",") if o],
                       allow_methods=["GET", "POST", "PATCH"], allow_headers=["authorization", "content-type"],
                       allow_credentials=False)
    app.add_middleware(BodyLimit, limit=settings.max_request_bytes)
    hits: dict[str, deque] = defaultdict(deque)
    lock = threading.Lock()
    swept = [time.monotonic()]
    app.state.rate_hits = hits

    @app.middleware("http")
    async def envelope(request: Request, call_next):
        request.state.request_id = str(uuid.uuid4())
        if not request.url.path.startswith("/api/"):
            return await handle(request, call_next, time.perf_counter(), None)
        started = time.perf_counter()
        # Span and metrics carry the route template, never the concrete path or query string.
        with telemetry.span("HTTP request", kind="server", traceparent=request.headers.get("traceparent"),
                            **{"http.request.method": request.method, "acip.request_id": request.state.request_id}) as sp:
            response = await handle(request, call_next, started, sp.trace_id)
            # The matched route's own path is relative to the router it was included from.
            # An unknown API path lands on the web app's catch-all route when the web build is present.
            route = getattr(request.scope.get("route"), "path", None) or "unmatched"
            if route == SPA_ROUTE:
                route = "unmatched"
            if route.startswith("/") and not route.startswith(API_PREFIX):
                route = API_PREFIX + route
            sp.rename(f"{request.method} {route}")
            sp.set(**{"http.route": route, "http.response.status_code": response.status_code})
            if response.status_code >= 500:
                sp.fail(f"HTTP {response.status_code}")
            labels = {"http.request.method": request.method, "http.route": route,
                      "status_class": f"{response.status_code // 100}xx"}
            telemetry.count("acip.http.server.requests", **labels)
            telemetry.record("acip.http.server.duration", (time.perf_counter() - started) * 1000, **labels)
            return response

    async def handle(request: Request, call_next, started: float, trace_id: str | None):
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_request_bytes:
            return JSONResponse(error_body(request, "payload_too_large", "Request body is too large."), 413)
        host = request.client.host if request.client else "-"
        # The signed intake never reads Authorization, so a caller could pick a new bucket with every request: it is
        # limited by where it comes from instead.
        machine = request.method == "POST" and request.url.path.endswith(SIGNED_INTAKE)
        key = f"machine:{host}" if machine else request.headers.get("authorization", "")[-24:] or host
        now = time.monotonic()
        with lock:
            if now - swept[0] > 60:   # forget callers that sent nothing for a minute, so the table cannot grow for ever
                swept[0] = now
                for old in [k for k, v in hits.items() if not v or now - v[-1] > 60]:
                    del hits[old]
            q = hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            limited = len(q) >= settings.rate_limit_per_minute
            if not limited:
                q.append(now)
        if limited and request.url.path.startswith("/api/"):
            return JSONResponse(error_body(request, "rate_limited", "Too many requests. Retry in a minute."), 429,
                                headers={"Retry-After": "60"})
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path != DOCS_PATH:               # the interactive API page loads its script from a CDN; it gets no policy
            response.headers["Content-Security-Policy"] = CSP_API if request.url.path.startswith("/api/") else CSP_CONSOLE
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        if request.url.path.startswith("/api/"):
            # Structured log: no query strings, bodies, tokens or user identifiers.
            line = {"request_id": request.state.request_id, "method": request.method,
                    "path": request.url.path, "status": response.status_code,
                    "ms": round((time.perf_counter() - started) * 1000, 1)}
            if trace_id:
                line["trace_id"] = trace_id
            log.info(json.dumps(line))
        return response

    @app.exception_handler(ApiError)
    async def _api(request: Request, e: ApiError):
        return JSONResponse(error_body(request, e.code, e.message, e.details), e.status)

    @app.exception_handler(PlanError)
    @app.exception_handler(CaseError)
    async def _domain(request: Request, e):
        return JSONResponse(error_body(request, e.code, e.message), e.status)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, e: RequestValidationError):
        # Locations and messages only: submitted values are not echoed back.
        details = [{"loc": [str(p) for p in err["loc"]], "msg": err["msg"]} for err in e.errors()[:20]]
        return JSONResponse(error_body(request, "validation_error", "The request is not valid.", details), 422)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, e: StarletteHTTPException):
        return JSONResponse(error_body(request, "http_error", str(e.detail)), e.status_code)

    @app.exception_handler(DataError)
    @app.exception_handler(UnicodeEncodeError)
    @app.exception_handler(RecursionError)
    async def _unstorable(request: Request, e: Exception):
        """A value the database cannot hold (a NUL character, a number out of range, text that is not Unicode) or a
        document nested too deep. The request's transaction was rolled back; this is the caller's input, not a fault."""
        log.warning("unstorable input request_id=%s kind=%s", getattr(request.state, "request_id", None), type(e).__name__)
        return JSONResponse(error_body(request, "unstorable_input", "The request holds a value that cannot be stored "
                                       "(for example a NUL character, a number out of range, or nesting that is too deep). "
                                       "Nothing was stored."), 422)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, e: Exception):
        log.exception("unhandled error request_id=%s", getattr(request.state, "request_id", None))
        return JSONResponse(error_body(request, "internal_error", "An internal error occurred."), 500)

    for r in (auth.router, ai.router, ai_containment.router, ai_data.router, ai_graph.router, machine.router,
              inventory.router, operations.router, compliance.router, intel.router, semantic.router, network.router,
              simulation.router):
        app.include_router(r, prefix=API_PREFIX)

    if WEB_DIST.is_dir():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get(SPA_ROUTE, include_in_schema=False)
        async def spa(path: str):
            if path.startswith("api/"):
                raise StarletteHTTPException(404, "Not found")
            return FileResponse(WEB_DIST / "index.html")
    return app


app = create_app()
