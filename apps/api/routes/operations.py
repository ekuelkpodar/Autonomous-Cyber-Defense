import uuid
from datetime import date
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from apps.api.deps import ApiError, Ctx, get_ctx, get_or_404, paginate
from packages.agents import gateway, retrieval
from packages.agents.contracts import AgentRequest, EvidenceItem
from packages.agents.providers import DisabledProvider, MockProvider, Provider
from packages.aigov import response as ai_response
from packages.compliance.service import attach_linked_controls
from packages.connectors import opdocs
from packages.core import cases, custody, telemetry
from packages.core.anchors import NOTE as ANCHOR_NOTE
from packages.core.anchors import verify_anchors
from packages.core.audit import audit, flush, verify_chain
from packages.core.db import execute, jdump, one, plain, rows
from packages.core.outbox import enqueue_for_assets, enqueue_projection
from packages.detection import attack, crossref
from packages.domain.contracts import (
    AgentRunCreate,
    AlertPatch,
    EvidenceCreate,
    ExportCreate,
    IncidentCreate,
    PlanCreate,
    PlanReview,
    QuestionIn,
    Strict,
    Uuid,
)
from packages.network_science import snapshot
from packages.policy.registry import ACTIONS, REGISTRY_VERSION
from packages.risk import (
    access_review,
    backups,
    baselines,
    classifications,
    continuity,
    devices,
    encryption,
    exercises,
    exposure,
    firewall,
    labreports,
    patching,
    provenance,
    secrets_meta,
    vendors,
)
from packages.workflows import plans as wf

router = APIRouter(tags=["operations"])

AUDIT_VERIFY_WINDOW = 50_000      # audit entries rehashed in one request; more is continued, never called verified

# Overridable in tests to exercise provider failure and malicious-output handling.
PROVIDER_OVERRIDE: dict[str, Provider] = {}


def provider_for(name: str) -> Provider:
    if "provider" in PROVIDER_OVERRIDE:
        return PROVIDER_OVERRIDE["provider"]
    return MockProvider() if name == "mock" else DisabledProvider()


# ---- alerts ---------------------------------------------------------------------------------
@router.get("/alerts")
def list_alerts(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None,
                status: str | None = None, severity: str | None = None, rule_id: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """
        SELECT al.*, a.name AS asset_name, a.external_id AS asset_external_id, a.criticality AS asset_criticality,
               (SELECT count(*) FROM alert_events ae WHERE ae.alert_id = al.id) AS event_count,
               (SELECT ia.incident_id FROM incident_alerts ia WHERE ia.alert_id = al.id ORDER BY ia.incident_id LIMIT 1) AS incident_id
        FROM {page} al JOIN assets a ON a.id = al.asset_id
        WHERE true""",
                    {"s": status, "sev": severity, "r": rule_id}, limit, cursor, alias="al", page_of="alerts",
                    page_where="(CAST(:s AS text) IS NULL OR status = :s) AND (CAST(:sev AS text) IS NULL OR severity = :sev) "
                               "AND (CAST(:r AS text) IS NULL OR rule_id = :r)")


@router.get("/alerts/cross-source")
def alerts_cross_source(hours: int = Query(crossref.DEFAULT_HOURS, ge=1, le=crossref.MAX_HOURS), ctx: Ctx = Depends(get_ctx, scope="function")):
    """Open alerts on one asset that rest on records from different origins, side by side with their evidence. Derived on
    each read; nothing is written and no group is an incident."""
    ctx.require("tenant.read")
    return crossref.groups(ctx.conn, hours)


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    a = get_or_404(ctx.conn, "alerts", alert_id, "Alert")
    a["events"] = rows(ctx.conn, """SELECT e.id, e.event_id, e.source, e.observed_at, e.event_class, e.outcome,
                                           e.evidence_ref, e.classification FROM events e
                                    JOIN alert_events ae ON ae.event_id = e.id WHERE ae.alert_id = :a
                                    ORDER BY e.observed_at""", a=a["id"])
    a["labels"] = rows(ctx.conn, """SELECT l.id, l.disposition, l.note, l.created_at, l.rule_version, l.features,
                                           u.email AS labelled_by
                                    FROM alert_labels l LEFT JOIN users u ON u.id = l.labelled_by
                                    WHERE l.alert_id = :a ORDER BY l.created_at DESC, l.id DESC""", a=a["id"])
    a["techniques"] = attack.for_rule(ctx.conn, a["rule_id"], a["rule_version"])
    attach_linked_controls(ctx.conn, a["techniques"])
    a["technique_note"] = attack.DISCLAIMER
    a["technique_mapping_note"] = attack.RULE_TECHNIQUE_NOTES.get(a["rule_id"], "")
    return a


@router.patch("/alerts/{alert_id}")
def patch_alert(alert_id: str, body: AlertPatch, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("alert.triage")
    before = get_or_404(ctx.conn, "alerts", alert_id, "Alert")
    if body.expected_version is not None and body.expected_version != before["version"]:
        raise ApiError(409, "conflict", "The alert changed since you loaded it. Reload and retry.")
    after = one(ctx.conn, """
        UPDATE alerts SET status = coalesce(:s, status), disposition = coalesce(:d, disposition),
               disposition_note = coalesce(:n, disposition_note),
               suppressed_until = CASE WHEN CAST(:m AS integer) IS NULL THEN suppressed_until
                                       ELSE now() + make_interval(mins => CAST(:m AS integer)) END,
               updated_at = now(), version = version + 1
        WHERE id = :id AND version = :v RETURNING *""",
                id=before["id"], v=before["version"], s=body.status, d=body.disposition, n=body.disposition_note,
                m=body.suppress_minutes)
    if after is None:
        raise ApiError(409, "conflict", "The alert changed since you loaded it. Reload and retry.")
    if body.disposition is not None and body.disposition != before["disposition"]:
        # Every changed judgement is kept as labelled data, with what the rule measured at that moment.
        features = {k: after["evidence"][k] for k in ("peak_count", "event_count") if k in after["evidence"]}
        execute(ctx.conn, """INSERT INTO alert_labels (tenant_id, alert_id, rule_id, rule_version, disposition, note,
                               labelled_by, features)
                             VALUES (:t, :a, :r, :v, :d, :n, :u, CAST(:f AS jsonb))""",
                t=ctx.tenant_id, a=after["id"], r=after["rule_id"], v=after["rule_version"], d=body.disposition,
                n=body.disposition_note, u=ctx.user_id,
                f=jdump({**features, "severity": after["severity"], "kev_escalation": after["kev_escalation"]}))
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="alert.triage", object_type="alert",
          object_id=str(before["id"]), before={"status": before["status"], "disposition": before["disposition"]},
          after={"status": after["status"], "disposition": after["disposition"]}, correlation_id=ctx.request_id)
    enqueue_for_assets(ctx.conn, ctx.tenant_id, "risk.recompute", [after["asset_id"]])   # drift confirmation feeds control gap
    enqueue_projection(ctx.conn, ctx.tenant_id, [after["asset_id"]])
    return after


# ---- incidents ------------------------------------------------------------------------------
@router.get("/incidents")
def list_incidents(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT i.*, (SELECT count(*) FROM incident_alerts ia WHERE ia.incident_id = i.id) AS alert_count
                                 FROM incidents i WHERE true""", {}, limit, cursor, alias="i")


@router.post("/incidents", status_code=201)
def create_incident(body: IncidentCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("incident.write")
    return cases.create_incident(ctx.conn, ctx.tenant_id, ctx.user_id, body)


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    get_or_404(ctx.conn, "incidents", incident_id, "Incident")
    return cases.incident_detail(ctx.conn, incident_id)


@router.get("/incidents/{incident_id}/impact")
def incident_impact(incident_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """The services that could be affected, from the assets the incident's alerts name and the declared dependencies.
    Derived on each read and never stored."""
    ctx.require("tenant.read")
    incident = get_or_404(ctx.conn, "incidents", incident_id, "Incident")
    try:
        return exposure.incident_reach(ctx.conn, incident)
    except snapshot.SnapshotTooLarge as e:
        raise ApiError(413, "network_too_large", f"This tenant's dependency network has more than {e.limit} {e.what}. Nothing was computed.",
                       {"what": e.what, "limit": e.limit}) from e


class IncidentPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["investigating", "contained_simulated", "closed"]
    disposition: str | None = Field(default=None, max_length=2000)
    disposition_code: Literal["confirmed_policy_violation", "authorized_activity", "false_positive", "insufficient_evidence", "duplicate",
                              "exercise"] | None = None


@router.patch("/incidents/{incident_id}")
def patch_incident(incident_id: str, body: IncidentPatch, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("incident.write")
    get_or_404(ctx.conn, "incidents", incident_id, "Incident")
    if body.disposition_code and body.status != "closed":
        raise ApiError(422, "disposition_only_on_close", "A disposition code is given when an incident is closed.")
    if body.status == "closed":
        # An incident that a containment names is not closed over an open containment, and says why it is closed.
        problems = ai_response.closing_problems(ctx.conn, incident_id, body.disposition_code)
        if problems:
            raise ApiError(409, "response_not_finished", " ".join(problems))
    return cases.set_incident_status(ctx.conn, ctx.tenant_id, ctx.user_id, incident_id, body.status, body.disposition, body.disposition_code)


@router.get("/incidents/{incident_id}/ai-response")
def incident_ai_response(incident_id: uuid.UUID, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Where the incident stands in its AI response, derived from the containments that name it. Read-only."""
    ctx.require("tenant.read")
    out = ai_response.stage(ctx.conn, str(incident_id))
    if out is None:
        raise ApiError(404, "not_found", "Incident not found.")
    return plain(out)


# ---- evidence -------------------------------------------------------------------------------
@router.post("/evidence", status_code=201)
def post_evidence(body: EvidenceCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("evidence.write")
    ev = cases.register_evidence(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.settings.artifacts_dir)
    ev.pop("content_path", None)
    return ev


@router.get("/evidence")
def list_evidence(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, """SELECT id, uri, sha256, collected_at, classification, description, valid_until,
                                        incident_id, size_bytes, created_at,
                                        (valid_until IS NOT NULL AND valid_until < now()) AS expired
                                 FROM evidence WHERE true""", {}, limit, cursor)


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    ev = get_or_404(ctx.conn, "evidence", evidence_id, "Evidence")
    ev.pop("content_path", None)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="evidence.read", object_type="evidence",
          object_id=str(ev["id"]), correlation_id=ctx.request_id)
    custody.note_access(ctx.conn, ctx.tenant_id, ctx.user_id, str(ev["id"]))
    return ev


class CustodyTransfer(Strict):
    holder: str = Field(min_length=1, max_length=200)           # who holds the item now, as the person recording it states
    note: str | None = Field(default=None, max_length=1000)


@router.get("/evidence/{evidence_id}/custody")
def evidence_custody(evidence_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """The custody chain of one evidence record: registration, reads through the API, stated hand-overs and checks of the
    held copy, in order."""
    ctx.require("tenant.read")
    return custody.chain(ctx.conn, get_or_404(ctx.conn, "evidence", evidence_id, "Evidence"))


@router.post("/evidence/{evidence_id}/custody/transfers", status_code=201)
def evidence_transfer(evidence_id: str, body: CustodyTransfer, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("evidence.write")
    ev = get_or_404(ctx.conn, "evidence", evidence_id, "Evidence")
    return custody.transfer(ctx.conn, ctx.tenant_id, ctx.user_id, ev, body.holder, body.note, ctx.request_id)


@router.post("/evidence/{evidence_id}/custody/checks", status_code=201)
def evidence_check(evidence_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Compare the copy held here with the registered digest and record the outcome. Only 'copy_matches' is a pass."""
    ctx.require("evidence.write")
    ev = get_or_404(ctx.conn, "evidence", evidence_id, "Evidence")
    return custody.check(ctx.conn, ctx.tenant_id, ctx.user_id, ev, ctx.settings.artifacts_dir, ctx.request_id)


# ---- component baselines --------------------------------------------------------------------
class BaselineIn(Strict):
    asset_id: Uuid
    note: str | None = Field(default=None, max_length=1000)


@router.get("/baselines/drift")
def baseline_drift(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Per asset: what the inventory states now against the newest approved component baseline. Derived on each read."""
    ctx.require("tenant.read")
    return baselines.drift(ctx.conn)


@router.post("/baselines", status_code=201)
def baseline_approve(body: BaselineIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record the asset's current component list as its approved baseline."""
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "assets", body.asset_id, "Asset")
    try:
        return baselines.approve(ctx.conn, ctx.tenant_id, ctx.user_id, body.asset_id, body.note, ctx.request_id)
    except baselines.BaselineError as e:
        raise ApiError(e.status, e.code, e.message) from e


# ---- firewall rule exports ------------------------------------------------------------------
class FirewallExportIn(Strict):
    """An operator-exported rule list for one asset, as text in the format ``acip-firewall-rules-1``."""
    asset_id: Uuid
    document: str = Field(min_length=1, max_length=2_000_000)


def _firewall(call):
    try:
        return call()
    except firewall.FirewallError as e:
        raise ApiError(e.status, e.code, e.message) from e


@router.get("/firewall/assets")
def firewall_overview(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Per asset: the newest rule export against the newest approved one. A comparison of documents, derived on each read."""
    ctx.require("tenant.read")
    return firewall.overview(ctx.conn)


@router.post("/firewall/exports", status_code=201)
def firewall_import(body: FirewallExportIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("inventory.import")
    get_or_404(ctx.conn, "assets", body.asset_id, "Asset")
    return _firewall(lambda: firewall.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.asset_id, body.document, ctx.request_id))


@router.post("/firewall/exports/{export_id}/approve", status_code=201)
def firewall_approve(export_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Another person's approval of one export. Nothing is sent to any device."""
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "firewall_exports", export_id, "Export")
    return _firewall(lambda: firewall.approve(ctx.conn, ctx.tenant_id, ctx.user_id, export_id, ctx.request_id))


# ---- operator-supplied documents: device compliance, lab reports, file classifications ------
class DocumentIn(Strict):
    """Text of one operator-supplied document in the format its route names."""
    document: str = Field(min_length=1, max_length=5_000_000)


class AssetDocumentIn(DocumentIn):
    asset_id: Uuid


def _document(call):
    try:
        return call()
    except opdocs.DocumentError as e:
        raise ApiError(e.status, e.code, e.message) from e


@router.get("/devices/compliance")
def device_compliance(stale_days: int = Query(devices.DEFAULT_STALE_DAYS, ge=1, le=devices.MAX_STALE_DAYS),
                      ctx: Ctx = Depends(get_ctx, scope="function")):
    """The newest device compliance export, as the exporting system states it, with its age."""
    ctx.require("tenant.read")
    return devices.overview(ctx.conn, stale_days)


@router.post("/devices/compliance/exports", status_code=201)
def device_compliance_import(body: DocumentIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("inventory.import")
    return _document(lambda: devices.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.document, ctx.request_id))


@router.get("/lab-assessments")
def lab_assessments(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Per asset: the newest authorized lab report against the one before it. Findings as the report states them."""
    ctx.require("tenant.read")
    return labreports.overview(ctx.conn)


@router.post("/lab-assessments", status_code=201)
def lab_assessment_import(body: AssetDocumentIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Take the result list of an assessment run elsewhere against a lab, test or staging target. Nothing is probed."""
    ctx.require("inventory.import")
    get_or_404(ctx.conn, "assets", body.asset_id, "Asset")
    return _document(lambda: labreports.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.asset_id, body.document, ctx.request_id))


@router.get("/file-classifications")
def file_classifications(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Each vendor's newest classification export, and the components whose stated hash it classifies. Raises no alert."""
    ctx.require("tenant.read")
    return classifications.overview(ctx.conn)


@router.post("/file-classifications", status_code=201)
def file_classifications_import(body: DocumentIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("inventory.import")
    return _document(lambda: classifications.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.document, ctx.request_id))


# ---- encryption posture ---------------------------------------------------------------------
class EncryptionRequirementIn(Strict):
    criticality: int = Field(ge=1, le=5)
    at_rest_required: bool
    in_transit_required: bool


class EncryptionStatementIn(Strict):
    asset_id: Uuid
    at_rest: Literal["yes", "no", "unknown"]
    in_transit: Literal["yes", "no", "unknown"]
    note: str | None = Field(default=None, max_length=1000)


@router.get("/encryption/posture")
def encryption_posture(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Each asset's stated encryption posture against the requirement declared for its criticality. Derived on each read."""
    ctx.require("tenant.read")
    return encryption.overview(ctx.conn)


@router.post("/encryption/requirements", status_code=201)
def encryption_requirement(body: EncryptionRequirementIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    return encryption.set_requirement(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)


@router.post("/encryption/statements", status_code=201)
def encryption_statement(body: EncryptionStatementIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record a person's statement of one asset's encryption posture. Nothing is measured."""
    ctx.require("compliance.write")
    get_or_404(ctx.conn, "assets", body.asset_id, "Asset")
    return encryption.state_posture(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)


# ---- exercise outcomes ----------------------------------------------------------------------
@router.get("/exercises")
def exercise_list(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Approved exercises on record, newest first, with their results as reported."""
    ctx.require("tenant.read")
    return exercises.overview(ctx.conn)


@router.get("/exercises/controls")
def exercise_controls(ctx: Ctx = Depends(get_ctx, scope="function")):
    """The newest exercise set against the controls it names. A reported gap is not a control's evidence status."""
    ctx.require("tenant.read")
    return exercises.control_view(ctx.conn)


@router.post("/exercises", status_code=201)
def exercise_import(body: DocumentIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Take the outcome list of an exercise that was run elsewhere with approval. The platform runs nothing."""
    ctx.require("inventory.import")
    return _document(lambda: exercises.store(ctx.conn, ctx.tenant_id, ctx.user_id, body.document, ctx.request_id))


# ---- access review --------------------------------------------------------------------------
class AccessDecision(Strict):
    identity_id: Uuid
    asset_id: Uuid
    decision: Literal["keep", "flag_for_removal"]
    note: str | None = Field(default=None, max_length=1000)


@router.get("/access-review")
def access_review_list(within_days: int = Query(access_review.DEFAULT_DAYS, ge=1, le=access_review.MAX_DAYS),
                       ctx: Ctx = Depends(get_ctx, scope="function")):
    """Every authorization the inventory states, with the newest review decision about it. Derived on each read."""
    ctx.require("tenant.read")
    return access_review.review(ctx.conn, within_days)


@router.post("/access-review/decisions", status_code=201)
def access_review_decide(body: AccessDecision, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record a decision about one stated authorization. It removes nothing, here or anywhere else."""
    ctx.require("compliance.review")
    try:
        return access_review.decide(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)
    except access_review.AccessReviewError as e:
        raise ApiError(e.status, e.code, e.message) from e


# ---- dependency provenance ------------------------------------------------------------------
class SignerIn(Strict):
    name: str = Field(min_length=1, max_length=200)
    public_key: str = Field(min_length=1, max_length=200)      # base64 of the 32 raw bytes of an Ed25519 public key


class AttestationIn(Strict):
    """Text of one DSSE envelope that holds an in-toto statement, as a build system wrote it."""
    envelope: str = Field(min_length=1, max_length=1_000_000)


def _provenance(ctx: Ctx, call):
    try:
        return call()
    except provenance.ProvenanceError as e:
        refused = {"tenant_id": ctx.tenant_id, "actor_id": ctx.user_id, "action": "provenance.attestation.refused",
                   "object_type": "provenance_attestation", "decision": "deny", "correlation_id": ctx.request_id}
        raise ApiError(e.status, e.code, e.message, audit_entry=refused if e.code == "signature_not_verified" else None) from e


@router.get("/supply-chain/components")
def supply_chain_components(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Packages the inventory states, across assets, with the hash each states and whether a signed statement names it."""
    ctx.require("tenant.read")
    return provenance.inventory(ctx.conn)


@router.get("/supply-chain/signers")
def supply_chain_signers(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return provenance.signers(ctx.conn)


@router.post("/supply-chain/signers", status_code=201)
def supply_chain_signer(body: SignerIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    return _provenance(ctx, lambda: provenance.register(ctx.conn, ctx.tenant_id, ctx.user_id, body.name, body.public_key, ctx.request_id))


@router.post("/supply-chain/signers/{signer_id}/revoke")
def supply_chain_revoke(signer_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.admin")
    get_or_404(ctx.conn, "provenance_signers", signer_id, "Signer")
    return _provenance(ctx, lambda: provenance.revoke(ctx.conn, ctx.tenant_id, ctx.user_id, signer_id, ctx.request_id))


@router.post("/supply-chain/attestations", status_code=201)
def supply_chain_attestation(body: AttestationIn, response: Response, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Accept a signed provenance statement when a signature verifies with a registered key. Only what it names is kept."""
    ctx.require("inventory.import")
    out, created = _provenance(ctx, lambda: provenance.accept(ctx.conn, ctx.tenant_id, ctx.user_id, body.envelope, ctx.request_id))
    if not created:
        response.status_code = 200
    return out


# ---- secret metadata ------------------------------------------------------------------------
class SecretRecord(Strict):
    """Metadata about one secret. There is no field for a value, and an unknown field is refused."""
    external_id: str = Field(min_length=1, max_length=200)
    kind: Literal["api_key", "password", "certificate", "token", "ssh_key", "other"]
    owner: str | None = Field(default=None, min_length=1, max_length=200)
    store_label: str | None = Field(default=None, min_length=1, max_length=200)
    identity: str | None = Field(default=None, min_length=1, max_length=200)      # external_id of an inventory identity
    rotation_days: int | None = Field(default=None, ge=1, le=3650)
    last_rotated_at: AwareDatetime | None = None
    expires_at: AwareDatetime | None = None
    status: Literal["active", "retired"] = "active"


@router.get("/secrets/records")
def secret_records(soon_days: int = Query(secrets_meta.DEFAULT_SOON_DAYS, ge=1, le=secrets_meta.MAX_SOON_DAYS),
                   ctx: Ctx = Depends(get_ctx, scope="function")):
    """Secret metadata with the rotation and expiry status derived from the stated dates. Never a value."""
    ctx.require("tenant.read")
    return secrets_meta.inventory(ctx.conn, soon_days)


@router.put("/secrets/records")
def secret_record(body: SecretRecord, response: Response, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    try:
        row, created = secrets_meta.put(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)
    except secrets_meta.SecretError as e:
        raise ApiError(e.status, e.code, e.message) from e
    response.status_code = 201 if created else 200
    return row


# ---- vendors --------------------------------------------------------------------------------
class VendorIn(Strict):
    external_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    provides: str | None = Field(default=None, max_length=500)
    criticality: int | None = Field(default=None, ge=1, le=5)


class VendorAssessment(Strict):
    conclusion: Literal["acceptable", "acceptable_with_conditions", "not_acceptable"]
    summary: str = Field(min_length=1, max_length=2000)
    valid_until: date
    evidence_ids: list[Uuid] = Field(min_length=1, max_length=vendors.MAX_SOURCES)

    @field_validator("valid_until")
    @classmethod
    def _year(cls, v: date) -> date:
        if not 2000 <= v.year <= 2200:
            raise ValueError("valid_until is outside the years 2000 to 2200")
        return v


class VendorReview(Strict):
    decision: Literal["accepted", "rejected"]
    comment: str | None = Field(default=None, max_length=1000)


@router.get("/vendors")
def vendor_list(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Vendors with the state derived from each one's newest assessment. Only 'accepted' is a pass."""
    ctx.require("tenant.read")
    return vendors.overview(ctx.conn)


@router.put("/vendors")
def vendor_put(body: VendorIn, response: Response, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.write")
    row, created = vendors.put_vendor(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)
    response.status_code = 201 if created else 200
    return row


@router.get("/vendors/{vendor_id}")
def vendor_detail(vendor_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return vendors.detail(ctx.conn, get_or_404(ctx.conn, "vendors", vendor_id, "Vendor"))


@router.post("/vendors/{vendor_id}/assessments", status_code=201)
def vendor_assess(vendor_id: str, body: VendorAssessment, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Submit an assessment that names its sources. It counts for nothing until another person reviews it."""
    ctx.require("compliance.write")
    vendor = get_or_404(ctx.conn, "vendors", vendor_id, "Vendor")
    try:
        return vendors.assess(ctx.conn, ctx.tenant_id, ctx.user_id, vendor, body, ctx.request_id)
    except vendors.VendorError as e:
        raise ApiError(e.status, e.code, e.message) from e


@router.post("/vendor-assessments/{assessment_id}/review")
def vendor_review(assessment_id: str, body: VendorReview, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("compliance.review")
    get_or_404(ctx.conn, "vendor_assessments", assessment_id, "Assessment")
    try:
        return vendors.review(ctx.conn, ctx.tenant_id, ctx.user_id, assessment_id, body.decision, body.comment, ctx.request_id)
    except vendors.VendorError as e:
        raise ApiError(e.status, e.code, e.message) from e


# ---- backups --------------------------------------------------------------------------------
class BackupRecord(Strict):
    service_id: Uuid
    taken_at: AwareDatetime
    label: str = Field(min_length=1, max_length=200)
    declared_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    size_bytes: int | None = Field(default=None, ge=0, le=9_000_000_000_000_000)
    encrypted: bool | None = None
    location_kind: Literal["same_site", "other_site", "offline", "not_stated"] = "not_stated"


@router.get("/backups/services")
def backup_services(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Per business service: the newest backup record against the recovery point objective, the newest restore test, and
    the last check of that test's evidence copy."""
    ctx.require("tenant.read")
    return backups.services(ctx.conn)


@router.post("/backups/records", status_code=201)
def backup_record(body: BackupRecord, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record a statement about a backup of one service. No backup is held, opened or checked."""
    ctx.require("compliance.write")
    try:
        return backups.record(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)
    except backups.BackupError as e:
        raise ApiError(e.status, e.code, e.message) from e


# ---- continuity -----------------------------------------------------------------------------
class ContinuityExercise(Strict):
    service_id: Uuid
    kind: Literal["tabletop", "restore_test", "failover_test"]
    held_on: date
    scenario: str = Field(min_length=1, max_length=500)
    recovery_minutes: int | None = Field(default=None, ge=0, le=10_000_000)
    data_loss_minutes: int | None = Field(default=None, ge=0, le=10_000_000)
    evidence_id: Uuid | None = None
    note: str | None = Field(default=None, max_length=1000)

    @field_validator("held_on")
    @classmethod
    def _year(cls, v: date) -> date:
        if v.year < 2000:
            raise ValueError("held_on is before the year 2000")
        return v


@router.get("/continuity/services")
def continuity_services(within_days: int = Query(continuity.DEFAULT_DAYS, ge=1, le=continuity.MAX_DAYS), ctx: Ctx = Depends(get_ctx, scope="function")):
    """Each business service's stated recovery objectives, conflicts with what it depends on, and its latest exercise record."""
    ctx.require("tenant.read")
    return continuity.services(ctx.conn, within_days)


@router.get("/continuity/services/{service_id}")
def continuity_service(service_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return continuity.service(ctx.conn, get_or_404(ctx.conn, "business_services", service_id, "Service"))


@router.post("/continuity/exercises", status_code=201)
def continuity_record(body: ContinuityExercise, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Record an exercise for one service. One person's record; it changes no objective and no other record."""
    ctx.require("compliance.write")
    try:
        return continuity.record(ctx.conn, ctx.tenant_id, ctx.user_id, body, ctx.request_id)
    except continuity.ContinuityError as e:
        raise ApiError(e.status, e.code, e.message) from e


# ---- agent runs -----------------------------------------------------------------------------
def _agent_evidence(ctx: Ctx, body: AgentRunCreate) -> tuple[list[EvidenceItem], str | None]:
    if body.task_type == "incident_summary":
        if not body.incident_id:
            raise ApiError(422, "validation_error", "incident_id is required for incident_summary.")
        get_or_404(ctx.conn, "incidents", body.incident_id, "Incident")
        alerts = rows(ctx.conn, """SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id = a.id
                                   WHERE ia.incident_id = CAST(:i AS uuid)""", i=body.incident_id)
    else:
        if not body.alert_id:
            raise ApiError(422, "validation_error", "alert_id is required for alert_triage.")
        alerts = [get_or_404(ctx.conn, "alerts", body.alert_id, "Alert")]
        if body.incident_id:
            # The run and its timeline entry are stored under this id. A foreign key is checked without row-level security,
            # so the incident is looked up here, on the tenant's connection.
            get_or_404(ctx.conn, "incidents", body.incident_id, "Incident")
    items: list[EvidenceItem] = []
    for a in alerts:
        evs = rows(ctx.conn, """SELECT e.id, e.event_class, e.outcome, e.severity, e.observed_at, e.source, e.attributes
                                FROM events e JOIN alert_events ae ON ae.event_id = e.id WHERE ae.alert_id = :a
                                ORDER BY e.observed_at LIMIT 50""", a=a["id"])
        items.append(EvidenceItem(id=f"alert:{a['id']}", kind="alert", data=plain({
            "rule": f"{a['rule_id']}@{a['rule_version']}", "severity": a["severity"], "status": a["status"],
            "title": a["title"], "reasons": a["reasons"], "event_ids": [f"event:{e['id']}" for e in evs]})))
        items += [EvidenceItem(id=f"event:{e['id']}", kind="event", data=plain({
            k: e[k] for k in ("event_class", "outcome", "severity", "observed_at", "source", "attributes")}))
            for e in evs]
        if a["finding_id"]:
            f = one(ctx.conn, """SELECT f.id, f.status, f.match_basis, v.external_id FROM vulnerability_findings f
                                 JOIN vulnerabilities v ON v.id = f.vulnerability_id WHERE f.id = :f""", f=a["finding_id"])
            if f:
                items.append(EvidenceItem(id=f"finding:{f['id']}", kind="finding", data={
                    "vulnerability": f["external_id"], "status": f["status"], "match_basis": f["match_basis"]}))
    unique = {i.id: i for i in items}
    return list(unique.values()), body.incident_id


@router.post("/assistant/answers")
def ask(body: QuestionIn, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Answer a question from this tenant's records, with checked citations, or abstain. The question and the
    answer are not stored; the audit entry holds counts only."""
    ctx.require("agent.run")
    out = retrieval.answer(ctx.conn, ctx.tenant_id, ctx.user_id, body.question, provider_for(ctx.settings.agent_provider))
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="agent.answer", object_type="question",
          after={"status": out["status"], "terms": len(out["retrieval"]["terms"]), "passages": len(out["passages"]),
                 "claims": len(out["claims"]), "provider": out["provider"], "retrieval": retrieval.RETRIEVAL_VERSION},
          correlation_id=ctx.request_id)
    return out


@router.post("/agent-runs", status_code=201)
def create_agent_run(body: AgentRunCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Bounded analysis. The result is advisory text with evidence citations; it triggers nothing."""
    ctx.require("agent.run")
    evidence, incident_id = _agent_evidence(ctx, body)
    ids = [e.id for e in evidence]
    req = AgentRequest(tenant_id=ctx.tenant_id, request_id=str(uuid.uuid4()), actor_id=ctx.user_id,
                       task_type=body.task_type, allowed_read_scope=ids, evidence_ids=ids, evidence=evidence)
    result = gateway.run(req, provider_for(ctx.settings.agent_provider))
    run = one(ctx.conn, """
        INSERT INTO agent_runs (tenant_id, task_type, status, incident_id, actor_id, request, result, provider,
           model, tokens_used, error)
        VALUES (:t, :tt, :st, CAST(:inc AS uuid), :a, CAST(:rq AS jsonb), CAST(:rs AS jsonb), :p, :m, :tok, :err)
        RETURNING *""",
              t=ctx.tenant_id, tt=body.task_type, st=result.status, inc=incident_id, a=ctx.user_id,
              rq=jdump({"request_id": req.request_id, "task_type": req.task_type, "evidence_ids": ids,
                        "budget_tokens": req.budget_tokens, "model_policy": req.model_policy}),
              rs=jdump(result.model_dump(mode="json")), p=result.provider, m=result.model, tok=result.tokens_used,
              err="; ".join(result.problems) or None)
    if incident_id:
        execute(ctx.conn, """INSERT INTO incident_timeline (tenant_id, incident_id, at, kind, description, ref_type,
                               ref_id, actor_id) VALUES (:t, CAST(:i AS uuid), now(), 'agent', :d, 'agent_run', :r, :a)""",
                t=ctx.tenant_id, i=incident_id, d=f"Agent analysis ({result.provider}): {result.status}",
                r=str(run["id"]), a=ctx.user_id)
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="agent.run", object_type="agent_run",
          object_id=str(run["id"]), decision="allow" if result.status == "completed" else "review_required",
          reason="; ".join(result.problems), evidence_refs=ids, correlation_id=ctx.request_id)
    return run


@router.get("/agent-runs/{run_id}")
def get_agent_run(run_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    return get_or_404(ctx.conn, "agent_runs", run_id, "Agent run")


# ---- plans ----------------------------------------------------------------------------------
@router.get("/action-types")
def action_types(ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("reference.read")
    return {"registry_version": REGISTRY_VERSION, "items": [
        {"id": a.id, "title": a.title, "policy_class": a.policy_class, "external_write": a.external_write,
         "preconditions": a.preconditions, "description": a.description,
         "mvp_handling": "simulation only" if a.policy_class == "R2" else "always denied"} for a in ACTIONS.values()]}


@router.get("/plans")
def list_plans(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 50, cursor: str | None = None):
    ctx.require("tenant.read")
    return paginate(ctx.conn, "SELECT * FROM action_plans WHERE true", {}, limit, cursor)


@router.post("/plans")
def create_plan(body: PlanCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("plan.write")
    plan, created = wf.create_plan(ctx.conn, ctx.tenant_id, ctx.user_id, ctx.role, body)
    return JSONResponse(plain(plan), status_code=201 if created else 200)


class PatchReviewDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(pattern=r"^[0-9a-f]{64}$")


@router.get("/patch-reviews")
def patch_review_queue(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Open findings grouped by the software they are on, in a stated order. Derived on each read."""
    ctx.require("tenant.read")
    return patching.queue(ctx.conn)


@router.post("/patch-reviews/drafts")
def draft_patch_review(body: PatchReviewDraft, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Draft the internal review plan for one item of the queue. An ordinary plan: policy, simulation and a second
    person's review follow as for any other, and nothing is patched."""
    ctx.require("plan.write")
    try:
        plan, created, item = patching.draft(ctx.conn, ctx.tenant_id, ctx.user_id, ctx.role, body.key)
    except patching.NotInQueue:
        raise ApiError(404, "not_found", "No item with this key is in the patch review queue now.") from None
    return JSONResponse({"plan": plain(plan), "created": created, "drafted_from": {"key": item["key"], "software": item["software"]},
                         "assets_not_named_in_this_plan": item["assets"]["total"] - len(item["assets"]["listed"])},
                        status_code=201 if created else 200)


@router.get("/plans/{plan_id}")
def get_plan(plan_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("tenant.read")
    plan = get_or_404(ctx.conn, "action_plans", plan_id, "Plan")
    plan["reviews"] = rows(ctx.conn, "SELECT reviewer_id, decision, outcome, comment, created_at FROM plan_reviews "
                                     "WHERE plan_id = :p ORDER BY created_at", p=plan["id"])
    cited = plan.get("simulation_run_ids") or []
    found = {str(r["id"]): r for r in rows(ctx.conn, "SELECT id, name, model_version, created_at FROM risk_scenarios "
                                                     "WHERE id = ANY(CAST(:i AS uuid[]))", i=cited)} if cited else {}
    # Derived on read. A run the author cited may have been removed since (retention); say so, do not hide it.
    plan["cited_simulations"] = [found.get(i) | {"stored": True} if i in found else {"id": i, "stored": False} for i in cited]
    return plan


@router.post("/plans/{plan_id}/simulate")
def simulate_plan(plan_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("plan.write")
    get_or_404(ctx.conn, "action_plans", plan_id, "Plan")
    return wf.simulate_plan(ctx.conn, ctx.tenant_id, ctx.user_id, ctx.role, plan_id)


@router.post("/plans/{plan_id}/review")
def review_plan(plan_id: str, body: PlanReview, ctx: Ctx = Depends(get_ctx, scope="function")):
    """Approve or reject the SIMULATION review. Refusals are persisted and audited, then returned as 409."""
    ctx.require("plan.review")
    get_or_404(ctx.conn, "action_plans", plan_id, "Plan")
    plan, outcome = wf.review_plan(ctx.conn, ctx.tenant_id, ctx.user_id, ctx.role, plan_id, body)
    ok = outcome in ("approved_verified", "rejected")
    return JSONResponse({"outcome": outcome, "plan": plain(plan)}, status_code=200 if ok else 409)


# ---- audit and export -----------------------------------------------------------------------
@router.get("/audit")
def list_audit(ctx: Ctx = Depends(get_ctx, scope="function"), limit: int = 100, before_seq: int | None = None,
               action: str | None = None, object_id: str | None = None):
    ctx.require("audit.read")
    flush(ctx.conn)
    items = rows(ctx.conn, """SELECT a.*, u.email AS actor_email FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
                              WHERE (CAST(:b AS bigint) IS NULL OR a.seq < :b)
                                AND (CAST(:ac AS text) IS NULL OR a.action LIKE :ac || '%')
                                AND (CAST(:o AS text) IS NULL OR a.object_id = :o)
                              ORDER BY a.seq DESC LIMIT :l""",
                 b=before_seq, ac=action, o=object_id, l=max(1, min(limit, 500)))
    return {"items": items, "next_before_seq": items[-1]["seq"] if len(items) == max(1, min(limit, 500)) else None}


@router.get("/audit/verify")
def audit_verify(after_seq: int | None = Query(None, ge=0), ctx: Ctx = Depends(get_ctx, scope="function")):
    """Check up to AUDIT_VERIFY_WINDOW entries. With more, `ok` is null and `next_after_seq` continues: not a pass until complete."""
    ctx.require("audit.read")
    try:
        out = verify_chain(ctx.conn, after_seq=after_seq, limit=AUDIT_VERIFY_WINDOW)
    except LookupError:
        raise ApiError(422, "unknown_sequence", "No audit entry with that sequence in this tenant.") from None
    if after_seq is not None and out["ok"] is True:
        # This call rehashed only what follows after_seq and trusted that entry's stored hash. By itself that is not a
        # pass for the log: only a caller that followed every window from the start may conclude one.
        out = {**out, "ok": None, "ok_after_seq": True,
               "note": "No break after the given sequence, up to the end of the log. Entries up to that sequence were not checked by this call."}
    return {**out, "window": AUDIT_VERIFY_WINDOW, "continued": after_seq is not None}


@router.get("/audit/anchors")
def audit_anchors(ctx: Ctx = Depends(get_ctx, scope="function")):
    """Compare this tenant's anchors with its audit log. Read-only: a request never writes an anchor."""
    ctx.require("audit.read")
    if not ctx.settings.audit_anchor_dir:
        return {"configured": False, "anchors": 0, "ok": None, "problems": [], "note": ANCHOR_NOTE}
    return {"configured": True, **verify_anchors(ctx.conn, ctx.tenant_id, ctx.settings.audit_anchor_dir, ctx.settings.audit_anchor_key,
                                                 chain_limit=AUDIT_VERIFY_WINDOW)}


@router.post("/exports", status_code=201)
def create_export(body: ExportCreate, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("export.create")
    get_or_404(ctx.conn, "incidents", body.incident_id, "Incident")
    try:
        out = cases.export_incident(ctx.conn, ctx.tenant_id, ctx.tenant["slug"], ctx.user_id, body.incident_id,
                                    ctx.settings.artifacts_dir, ctx.settings.export_signing_key)
    except Exception:
        telemetry.count("acip.exports", outcome="failed")
        raise
    telemetry.count("acip.exports", outcome="created")
    out.pop("path")
    return out


@router.get("/exports/{export_id}/download")
def download_export(export_id: str, ctx: Ctx = Depends(get_ctx, scope="function")):
    ctx.require("export.create")
    ex = get_or_404(ctx.conn, "exports", export_id, "Export")
    audit(ctx.conn, tenant_id=ctx.tenant_id, actor_id=ctx.user_id, action="export.download", object_type="export",
          object_id=str(ex["id"]), correlation_id=ctx.request_id)
    return FileResponse(ex["path"], media_type="application/zip", filename=f"acip-export-{ex['id']}.zip")
