import csv
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response

from apps.api.deps import ApiError, Ctx, get_ctx, get_or_404, paginate
from packages.connectors import sarif
from packages.connectors import telemetry as tparse
from packages.connectors.ingest import import_events, import_inventory, import_sbom, match_findings
from packages.connectors.sbom import SbomError, file_sha256
from packages.core import storable
from packages.core.audit import audit
from packages.core.db import execute, one, rows, scalar
from packages.core.outbox import enqueue
from packages.detection.alias_suggest import suggest_aliases
from packages.detection.matching import normalize_alias_token
from packages.domain.contracts import EventBatch, ProductAliasIn, SarifImport, TelemetryImport
from packages.risk import codescan, nonhuman

router = APIRouter(tags=["inventory and telemetry"])
TELEMETRY_API_LINES = 5000   # one request yields at most one event batch


@router.get("/assets")
def list_assets(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                q: str | None = Query(default=None, max_length=100), asset_type: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """
        SELECT a.*, (SELECT count(*) FROM vulnerability_findings f WHERE f.asset_id = a.id AND f.status = 'open') AS open_findings,
               (SELECT count(*) FROM alerts al WHERE al.asset_id = a.id AND al.status <> 'closed') AS active_alerts,
               (SELECT coalesce(json_agg(s.name ORDER BY s.name), '[]') FROM asset_services x
                  JOIN business_services s ON s.id = x.service_id WHERE x.asset_id = a.id) AS services
        FROM {src} a WHERE (CAST(:q AS text) IS NULL OR a.name ILIKE '%' || :q || '%' OR a.external_id ILIKE '%' || :q || '%')
          AND (CAST(:ty AS text) IS NULL OR a.asset_type = :ty)""".replace("{src}", "{src}" if q else "assets"),
                    {"q": q, "ty": asset_type}, limit, cursor, alias="a", scan="assets" if q else None)


@router.get("/assets/{asset_id}")
def get_asset(asset_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    a = get_or_404(ctx.conn, "assets", asset_id, "Asset")
    a["components"] = rows(ctx.conn, "SELECT id, name, vendor, product, component_version, purl, cpe, hashes, provenance FROM software_components WHERE asset_id = :a AND removed_at IS NULL ORDER BY name", a=a["id"])
    a["risk"] = rows(ctx.conn, """SELECT r.* FROM risk_assessments r JOIN vulnerability_findings f ON f.id = r.finding_id
                                    WHERE r.asset_id = :a AND f.status IN ('open', 'candidate')
                                    ORDER BY r.score DESC NULLS LAST, r.id""", a=a["id"])   # a closed finding's last score is not current
    return a


@router.get("/services")
def list_services(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return {"items": rows(ctx.conn, "SELECT * FROM business_services ORDER BY name"),
            "dependencies": rows(ctx.conn, "SELECT service_id, depends_on_id, dependency_type, redundant, confidence FROM service_dependencies")}


@router.get("/identities/non-human")
def non_human_identities(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Service and agent identities, AI agents and machine credentials, each with the owner its record states."""
    ctx.require("tenant.read")
    return nonhuman.inventory(ctx.conn)


@router.post("/imports/assets", status_code=201)
async def post_inventory(request: Request, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Inventory bundle as JSON, or a CSV of assets (header: external_id,name,asset_type,...)."""
    ctx.require("inventory.import")
    ctype = request.headers.get("content-type", "").split(";")[0].strip()
    raw = await request.body()
    if len(raw) > ctx.settings.max_request_bytes:
        raise ApiError(413, "payload_too_large", "Request body is too large.")
    bundle: dict[str, Any]
    if ctype == "text/csv":
        try:
            recs = list(csv.DictReader(io.StringIO(raw.decode("utf-8"))))
        except UnicodeDecodeError:
            raise ApiError(400, "invalid_body", "CSV must be UTF-8.") from None
        except csv.Error:
            raise ApiError(400, "invalid_body", "The CSV cannot be read (a field is too long or a quote is not closed).") from None
        for r in recs:
            if r.pop(None, None) is not None:           # more values than the header has columns
                r["unexpected_extra_columns"] = True    # an unknown field: the record is rejected with that reason
            for k in ("criticality",):
                if r.get(k):
                    r[k] = int(r[k]) if r[k].isascii() and r[k].isdigit() else r[k]
            if r.get("internet_exposed") not in (None, ""):
                r["internet_exposed"] = {"true": True, "false": False}.get(str(r["internet_exposed"]).lower(), r["internet_exposed"])
            for k in ("tags", "services"):
                r[k] = [x for x in (r.get(k) or "").split("|") if x]
            for k in [k for k, v in r.items() if v == ""]:
                del r[k]
        bundle = {"assets": recs, "source": "csv-import"}
    elif ctype == "application/json":
        try:
            bundle = json.loads(raw)
        except (ValueError, RecursionError):
            raise ApiError(400, "invalid_body", "Body is not valid JSON.") from None
        if not isinstance(bundle, dict) or any(not isinstance(bundle.get(k, []), list) for k in
                                               ("assets", "services", "dependencies", "identities", "components")):
            raise ApiError(422, "validation_error", "Expected an object with list sections.")
        if bundle.get("data_label", "imported") not in ("synthetic", "imported"):
            raise ApiError(422, "validation_error", "data_label must be 'synthetic' or 'imported'.")
    else:
        raise ApiError(415, "unsupported_media_type", "Use application/json or text/csv.")
    why = storable.problem(bundle)
    if why:
        raise ApiError(422, "unstorable_input", f"Nothing was imported: {why}.")
    return import_inventory(ctx.conn, ctx.tenant_id, ctx.user_id, bundle, ctx.request_id)


@router.post("/imports/sbom", status_code=201)
async def post_sbom(request: Request, asset: str = Query(min_length=1, max_length=200),
                    sha256: str | None = Query(default=None, pattern="^[0-9a-fA-F]{64}$"),
                    ctx: Ctx = Depends(get_ctx, scope="function")):
    """CycloneDX JSON (1.4-1.6) or SPDX JSON (2.2, 2.3) as the component list of one asset, named by
    its external id. With ``sha256``, the uploaded bytes must have that SHA-256 or nothing is imported."""
    ctx.require("inventory.import")
    raw = await request.body()
    if len(raw) > ctx.settings.max_request_bytes:
        raise ApiError(413, "payload_too_large", "Request body is too large.")
    digest = file_sha256(raw)
    if sha256 is not None and sha256.lower() != digest:
        raise ApiError(422, "sbom_digest_mismatch",
                       "The file does not have the SHA-256 that was supplied. Nothing was imported.")
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise ApiError(400, "invalid_body", "Body is not valid JSON.") from None
    why = storable.problem(doc)
    if why:
        raise ApiError(422, "unstorable_input", f"Nothing was imported: {why}.")
    try:
        job = import_sbom(ctx.conn, ctx.tenant_id, ctx.user_id, asset, doc, ctx.request_id,
                          file_sha256=digest, digest_checked=sha256 is not None)
    except SbomError as e:
        raise ApiError(422, "invalid_sbom", str(e)) from None
    except (TypeError, AttributeError):
        raise ApiError(422, "invalid_sbom", "A field of the document has a type the format does not allow.") from None
    if job is None:
        raise ApiError(404, "not_found", "Asset not found.")
    return job


@router.post("/imports/events", status_code=201)
def post_events(body: EventBatch, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("events.import")
    return import_events(ctx.conn, ctx.tenant_id, ctx.tenant["slug"], ctx.user_id, body.events, ctx.request_id)


@router.get("/imports/telemetry/formats")
def telemetry_formats(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return {"parser_version": tparse.PARSER_VERSION, "max_lines": TELEMETRY_API_LINES, "formats": tparse.describe(),
            "note": "Parsers read a file an operator exported. Nothing connects to a sensor. They are written from each "
                    "tool's published format and tested on synthetic files only."}


@router.post("/imports/telemetry", status_code=201)
def post_telemetry(body: TelemetryImport, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Parse an exported sensor file and import the events it yields. A line that cannot become an event is
    reported with its line number and reason; it is not stored."""
    ctx.require("events.import")
    try:
        parsed = tparse.parse(body.format, body.content, body.asset_map, body.classification, max_lines=TELEMETRY_API_LINES)
    except tparse.FileTooLarge as e:
        raise ApiError(413, "file_too_large", f"The file has {e.lines} lines; at most {TELEMETRY_API_LINES} per request. "
                       "Use scripts/telemetry_import.py for a larger file.") from None
    for ev in parsed.events:
        ev["tenant_id"] = ctx.tenant["slug"]
    job = import_events(ctx.conn, ctx.tenant_id, ctx.tenant["slug"], ctx.user_id, parsed.events, ctx.request_id)
    return {"format": body.format, "parser_version": tparse.PARSER_VERSION, **parsed.summary(), "import_job": job}


@router.post("/imports/sarif", status_code=201)
def post_sarif(body: SarifImport, response: Response, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Store the results an operator's SARIF file reports. Only rule, level, file and line are read; no message or code."""
    ctx.require("inventory.import")
    try:
        out, created = codescan.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.repository, body.commit_ref, body.classification,
                                      body.content, ctx.request_id)
    except sarif.SarifError as e:
        raise ApiError(422, "invalid_sarif", str(e)) from None
    if not created:
        response.status_code = 200
    return out


@router.get("/code-scans")
def code_scans(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Per repository and tool: what the newest imported file reports, and how it differs from the import before it."""
    ctx.require("tenant.read")
    return codescan.overview(ctx.conn)


@router.get("/imports")
def list_imports(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM import_jobs WHERE true", {}, limit, cursor)


@router.get("/quarantine")
def list_quarantine(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT id, kind, reason, raw_sha256, import_job_id, resolved, created_at FROM quarantine WHERE true",
                    {}, limit, cursor)


@router.get("/events")
def list_events(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                q: str | None = Query(default=None, max_length=200), event_class: str | None = None,
                asset_id: str | None = None, outcome: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """
        SELECT e.id, e.event_id, e.source, e.schema_version, e.observed_at, e.ingested_at, e.event_class, e.outcome,
               e.severity, e.asset_id, a.name AS asset_name, a.external_id AS asset_external_id, e.attributes,
               e.evidence_ref, e.classification, e.raw_sha256, e.created_at
        FROM {src} e JOIN assets a ON a.id = e.asset_id
        WHERE (CAST(:q AS text) IS NULL OR e.search @@ plainto_tsquery('simple', :q))
          AND (CAST(:c AS text) IS NULL OR e.event_class = :c)
          AND (CAST(:o AS text) IS NULL OR e.outcome = :o)
          AND (CAST(:a AS text) IS NULL OR e.asset_id::text = :a)""".replace("{src}", "{src}" if q else "events"),
                    {"q": q, "c": event_class, "o": outcome, "a": asset_id}, limit, cursor, col="observed_at", alias="e",
                    scan="events" if q else None)


@router.get("/vulnerabilities")
def list_vulns(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
               q: str | None = Query(default=None, max_length=100), kev: bool | None = None,
               namespace: str | None = None):
    """Shared reference namespace (public and clearly labelled synthetic records). No tenant data."""
    ctx.require("reference.read")
    return paginate(ctx.conn, """
        SELECT v.id, v.external_id, v.namespace, v.title, v.vendor, v.product, v.cvss_score, v.cvss_source, v.epss,
               v.kev_listed, v.kev_date_added, v.kev_due_date, v.created_at, d.source_id, d.dataset_version, d.retrieved_at
        FROM vulnerabilities v LEFT JOIN reference_datasets d ON d.id = v.dataset_id
        WHERE (CAST(:q AS text) IS NULL OR v.external_id ILIKE '%' || :q || '%' OR v.title ILIKE '%' || :q || '%'
               OR v.product ILIKE '%' || :q || '%')
          AND (CAST(:kev AS boolean) IS NULL OR v.kev_listed = :kev)
          AND (CAST(:ns AS text) IS NULL OR v.namespace = :ns)""", {"q": q, "kev": kev, "ns": namespace},
                    limit, cursor, alias="v")


@router.get("/findings")
def list_findings(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                  status: str | None = None, asset_id: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """
        SELECT f.id, f.status, f.match_basis, f.confidence, f.first_seen, f.last_seen, f.created_at, f.provenance,
               f.asset_id, a.name AS asset_name, a.external_id AS asset_external_id, a.data_label AS asset_data_label,
               c.name AS component_name, c.component_version,
               v.external_id AS vulnerability, v.namespace AS vulnerability_namespace, v.title AS vulnerability_title,
               v.cvss_score, v.epss, v.kev_listed, d.source_id AS vulnerability_source, d.retrieved_at AS source_retrieved_at,
               r.score AS risk_score, r.coverage AS risk_coverage, r.uncertainty AS risk_uncertainty, r.explanation AS risk_explanation
        FROM {page} f JOIN assets a ON a.id = f.asset_id
        JOIN software_components c ON c.id = f.component_id JOIN vulnerabilities v ON v.id = f.vulnerability_id
        LEFT JOIN reference_datasets d ON d.id = v.dataset_id
        LEFT JOIN LATERAL (SELECT score, coverage, uncertainty, explanation FROM risk_assessments
                           WHERE finding_id = f.id ORDER BY created_at DESC, id DESC LIMIT 1) r ON true
        WHERE true""",
                    {"s": status, "a": asset_id}, limit, cursor, alias="f", page_of="vulnerability_findings",
                    page_where="(CAST(:s AS text) IS NULL OR status = :s) AND (CAST(:a AS text) IS NULL OR asset_id::text = :a)")


@router.post("/quarantine/{record_id}/resolve")
def resolve_quarantine(record_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """A person states that a quarantined record has been dealt with. It stays on record until
    the tenant's retention period for resolved records, if one is set, has passed."""
    ctx.require("inventory.import")
    rec = get_or_404(ctx.conn, "quarantine", record_id, "Quarantine record")
    if not rec["resolved"]:
        execute(ctx.conn, "UPDATE quarantine SET resolved = true, updated_at = now(), version = version + 1 WHERE id = :i",
                i=rec["id"])
        audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="quarantine.resolve", object_type="quarantine",
              object_id=str(rec["id"]), reason=rec["kind"], correlation_id=ctx.request_id)
    return {"id": str(rec["id"]), "resolved": True}


# ---- vendor / product aliases ---------------------------------------------------------------
ALIAS_NOTE = ("An alias is this tenant's statement that an inventory name and a CPE vendor and product are the same "
              "software. Findings that rely on one are marked 'alias' and capped below a direct identity match.")


def _alias_view(conn, a: dict[str, Any]) -> dict[str, Any]:
    known = scalar(conn, """SELECT EXISTS (SELECT 1 FROM vulnerability_products p JOIN vulnerabilities v
                              ON v.id = p.vulnerability_id WHERE p.product = :p AND EXISTS (
                                SELECT 1 FROM jsonb_array_elements(v.affected) e
                                WHERE lower(e->>'vendor') = :v AND lower(e->>'product') = :p))""",
                   p=a["cpe_product"], v=a["cpe_vendor"])
    return {**a, "match_vendor": a["match_vendor"] or None, "known_in_reference_data": bool(known)}


def _rematch(ctx: Ctx) -> dict[str, int]:
    counts = match_findings(ctx.conn, ctx.tenant_id)
    for topic in ("detect.findings", "risk.recompute", "graph.project"):
        enqueue(ctx.conn, ctx.tenant_id, topic, dedup_key=topic)
    return counts


@router.get("/product-aliases")
def list_aliases(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    items = rows(ctx.conn, "SELECT * FROM product_aliases ORDER BY match_product, match_vendor LIMIT 1000")
    return {"items": [_alias_view(ctx.conn, a) for a in items], "note": ALIAS_NOTE}


@router.get("/product-aliases/suggestions")
def alias_suggestions(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Aliases the loaded advisories make plausible for this tenant's inventory names. Read-only:
    an alias exists only after a person adds it."""
    ctx.require("tenant.read")
    return suggest_aliases(ctx.conn)


@router.post("/product-aliases", status_code=201)
def create_alias(body: ProductAliasIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("inventory.import")
    fields = {k: normalize_alias_token(getattr(body, k)) for k in ("match_product", "cpe_vendor", "cpe_product")}
    vendor = normalize_alias_token(body.match_vendor) if body.match_vendor else ""
    if None in fields.values() or vendor is None:
        raise ApiError(422, "invalid_alias", "Names may contain letters, digits, spaces, '.', '_', '+' and '-' only.")
    if scalar(ctx.conn, "SELECT 1 FROM product_aliases WHERE match_vendor = :v AND match_product = :p",
              v=vendor, p=fields["match_product"]):
        raise ApiError(409, "conflict", "An alias for this vendor and product already exists.")
    alias = one(ctx.conn, """INSERT INTO product_aliases (tenant_id, match_vendor, match_product, cpe_vendor,
                               cpe_product, note, created_by)
                             VALUES (:t, :mv, :mp, :cv, :cp, :n, :u) RETURNING *""",
                t=ctx.tenant_id, mv=vendor, mp=fields["match_product"], cv=fields["cpe_vendor"],
                cp=fields["cpe_product"], n=body.note, u=ctx.user_id) or {}
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="product_alias.create",
          object_type="product_alias", object_id=str(alias["id"]), reason=body.note or "",
          after={k: alias[k] for k in ("match_vendor", "match_product", "cpe_vendor", "cpe_product")},
          correlation_id=ctx.request_id)
    return {**_alias_view(ctx.conn, alias), "finding_matches": _rematch(ctx)}


@router.delete("/product-aliases/{alias_id}")
def delete_alias(alias_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("inventory.import")
    alias = get_or_404(ctx.conn, "product_aliases", alias_id, "Alias")
    execute(ctx.conn, "DELETE FROM product_aliases WHERE id = :id", id=alias["id"])
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="product_alias.delete",
          object_type="product_alias", object_id=str(alias["id"]),
          before={k: alias[k] for k in ("match_vendor", "match_product", "cpe_vendor", "cpe_product")},
          correlation_id=ctx.request_id)
    # Findings that existed only because of the alias are closed by the re-match.
    return {"deleted": str(alias["id"]), "finding_matches": _rematch(ctx)}
