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
from starlette.exceptions import HTTPException as StarletteHTTPException

from apps.api.deps import ApiError
from apps.api.routes import auth, compliance, intel, inventory, operations
from apps.api.settings import get_settings
from packages.core.cases import CaseError
from packages.core.db import get_engine
from packages.workflows.plans import PlanError
from workers.outbox import run_forever

log = logging.getLogger("acip.api")
WEB_DIST = Path(__file__).resolve().parents[1] / "web" / "dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.assert_safe()
    stop = threading.Event()
    if settings.inline_worker:
        threading.Thread(target=run_forever, args=(get_engine(settings.database_url), stop, 0.5),
                         daemon=True, name="inline-outbox-worker").start()
    yield
    stop.set()


def error_body(request: Request, code: str, message: str, details=None) -> dict:
    return {"error": {"code": code, "message": message,
                      "request_id": getattr(request.state, "request_id", None), "details": details}}


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="Autonomous Cybersecurity Intelligence Platform (MVP)", version="0.1.0",
                  lifespan=lifespan, openapi_url="/api/v1/openapi.json", docs_url="/api/v1/docs", redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=[o for o in settings.cors_origins.split(",") if o],
                       allow_methods=["GET", "POST", "PATCH"], allow_headers=["authorization", "content-type"],
                       allow_credentials=False)
    hits: dict[str, deque] = defaultdict(deque)
    lock = threading.Lock()

    @app.middleware("http")
    async def envelope(request: Request, call_next):
        request.state.request_id = str(uuid.uuid4())
        started = time.perf_counter()
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > settings.max_request_bytes:
            return JSONResponse(error_body(request, "payload_too_large", "Request body is too large."), 413)
        key = request.headers.get("authorization", "")[-24:] or (request.client.host if request.client else "-")
        now = time.monotonic()
        with lock:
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
        response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        if request.url.path.startswith("/api/"):
            # Structured log: no query strings, bodies, tokens or user identifiers.
            log.info(json.dumps({"request_id": request.state.request_id, "method": request.method,
                                 "path": request.url.path, "status": response.status_code,
                                 "ms": round((time.perf_counter() - started) * 1000, 1)}))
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

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, e: Exception):
        log.exception("unhandled error request_id=%s", getattr(request.state, "request_id", None))
        return JSONResponse(error_body(request, "internal_error", "An internal error occurred."), 500)

    for r in (auth.router, inventory.router, operations.router, compliance.router, intel.router):
        app.include_router(r, prefix="/api/v1")

    if WEB_DIST.is_dir():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        async def spa(path: str):
            if path.startswith("api/"):
                raise StarletteHTTPException(404, "Not found")
            return FileResponse(WEB_DIST / "index.html")
    return app


app = create_app()
