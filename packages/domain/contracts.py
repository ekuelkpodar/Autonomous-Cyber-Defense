"""Typed import and API contracts. Unknown fields are rejected."""
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictInt, StringConstraints, field_validator, model_validator

from packages.core import storable

# One id has one spelling: upper-case letters are accepted and stored in lower case, as the database writes them.
# Otherwise the same id written twice counts as two, and a lookup by text misses it.
Uuid = Annotated[str, StringConstraints(to_lower=True, pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]

EVENT_SCHEMA_VERSIONS = ("1.0",)
EVENT_CLASSES = ("authentication", "config_drift", "network", "process", "file", "other")
SEVERITIES = ("info", "low", "medium", "high", "critical")


YEARS = (1970, 2200)


class Strict(BaseModel):
    """Unknown fields are refused, and so is what the database could not hold or give back: NUL and halves of surrogate
    pairs anywhere in the document, numbers that are not finite, and a time outside ``YEARS`` (a time near year 1 or
    9999 overflows when it is converted to UTC, and one PostgreSQL stores beyond year 9999 cannot be read again)."""
    model_config = ConfigDict(extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _storable(cls, data: Any) -> Any:
        if isinstance(data, (dict, list, str, float)):
            why = storable.problem(data)
            if why:
                raise ValueError(why)
        return data

    @model_validator(mode="after")
    def _times_in_range(self) -> "Strict":
        for name in type(self).model_fields:
            v = getattr(self, name, None)
            if isinstance(v, (datetime, date)) and not YEARS[0] <= v.year <= YEARS[1]:
                raise ValueError(f"{name}: a time must be between the years {YEARS[0]} and {YEARS[1]}")
        return self


class AssetIn(Strict):
    external_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=300)
    asset_type: str = Field(min_length=1, max_length=100)
    environment: str | None = None
    owner: str | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    lifecycle: str = "active"
    tags: list[str] = []
    internet_exposed: bool | None = None
    safety_class: Literal["standard", "ot", "safety_critical"] = "standard"
    services: list[str] = []  # business service external_ids this asset SUPPORTS


class ServiceIn(Strict):
    external_id: str = Field(min_length=1, max_length=200)
    name: str
    owner: str | None = None
    criticality: int | None = Field(default=None, ge=1, le=5)
    rto_minutes: int | None = Field(default=None, ge=0, le=5_256_000)     # ten years
    rpo_minutes: int | None = Field(default=None, ge=0, le=5_256_000)


class DependencyIn(Strict):
    service: str
    depends_on: str
    dependency_type: str = "runtime"
    redundant: bool = False
    confidence: float = Field(default=1.0, ge=0, le=1)


class IdentityIn(Strict):
    external_id: str = Field(min_length=1, max_length=200)
    principal_type: Literal["human", "service", "agent"]
    display_name: str | None = None
    owner: str | None = Field(default=None, max_length=200)      # who answers for it, as the inventory states; not checked anywhere
    status: str = "active"
    roles: list[str] = []
    authorized_assets: list[str] = []


class ComponentIn(Strict):
    asset: str  # asset external_id
    name: str
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    purl: str | None = None
    cpe: str | None = None


class ProductAliasIn(Strict):
    """Maps how the tenant's inventory names a product onto the CPE vendor and product used by
    vulnerability data. ``match_vendor`` is optional: without it the alias applies to any vendor."""
    match_vendor: str | None = Field(default=None, max_length=100)
    match_product: str = Field(min_length=1, max_length=100)
    cpe_vendor: str = Field(min_length=1, max_length=100)
    cpe_product: str = Field(min_length=1, max_length=100)
    note: str | None = Field(default=None, max_length=500)


class InventoryBundle(Strict):
    data_label: Literal["synthetic", "imported"] = "imported"
    source: str = Field(default="manual-import", max_length=200)
    assets: list[AssetIn] = []
    services: list[ServiceIn] = []
    dependencies: list[DependencyIn] = []
    identities: list[IdentityIn] = []
    components: list[ComponentIn] = []


class EventIn(Strict):
    """OCSF-inspired normalized event, schema version 1.0."""
    schema_version: str
    event_id: str = Field(min_length=1, max_length=200)
    tenant_id: str | None = None  # informational only; the authenticated identity decides scope
    source: str = Field(min_length=1, max_length=200)
    observed_at: datetime
    event_class: str
    outcome: str | None = Field(default=None, max_length=100)
    asset_external_id: str = Field(min_length=1, max_length=200)
    severity: str
    evidence_ref: str | None = Field(default=None, max_length=500)
    classification: Literal["synthetic", "imported"]
    attributes: dict[str, Any] = {}

    @field_validator("schema_version")
    @classmethod
    def _sv(cls, v: str) -> str:
        if v not in EVENT_SCHEMA_VERSIONS:
            raise ValueError(f"unsupported schema_version {v!r}")
        return v

    @field_validator("event_class")
    @classmethod
    def _ec(cls, v: str) -> str:
        if v not in EVENT_CLASSES:
            raise ValueError(f"unsupported event_class {v!r}")
        return v

    @field_validator("severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        if v not in SEVERITIES:
            raise ValueError(f"unsupported severity {v!r}")
        return v

    @field_validator("observed_at")
    @classmethod
    def _tz(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("observed_at must include a timezone offset")
        return v


class EventBatch(Strict):
    events: list[Any] = Field(max_length=5000)  # non-object items are quarantined, not rejected


class TelemetryImport(Strict):
    """Text of one exported sensor file plus the operator's map from addresses or agent names to assets."""
    format: Literal["suricata-eve", "zeek-notice", "wazuh-alerts"]
    content: str = Field(min_length=1, max_length=4_000_000)
    asset_map: dict[str, str] = Field(max_length=5000)
    classification: Literal["synthetic", "imported"] = "imported"


class SarifImport(Strict):
    """Text of one SARIF 2.1.0 file exported from a repository pipeline, and the name the operator gives the repository."""
    repository: str = Field(min_length=1, max_length=200)
    commit_ref: str | None = Field(default=None, min_length=1, max_length=100)
    content: str = Field(min_length=1, max_length=4_000_000)
    classification: Literal["synthetic", "imported"] = "imported"


class AlertPatch(Strict):
    status: Literal["open", "acknowledged", "closed"] | None = None
    disposition: Literal["true_positive", "false_positive", "benign"] | None = None
    disposition_note: str | None = Field(default=None, max_length=2000)
    suppress_minutes: int | None = Field(default=None, ge=1, le=60 * 24 * 30)
    expected_version: int | None = None


class IncidentCreate(Strict):
    title: str = Field(min_length=3, max_length=300)
    severity: Literal["low", "medium", "high", "critical"]
    alert_ids: list[Uuid] = Field(default=[], max_length=100)
    summary: str | None = Field(default=None, max_length=5000)


class EvidenceCreate(Strict):
    uri: str | None = Field(default=None, max_length=1000)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    content_text: str | None = Field(default=None, max_length=1_000_000)
    classification: Literal["synthetic", "internal", "restricted"]
    description: str | None = Field(default=None, max_length=2000)
    incident_id: Uuid | None = None
    valid_until: datetime | None = None

    @field_validator("valid_until")
    @classmethod
    def _zone(cls, v: datetime | None) -> datetime | None:
        # Without an offset the database would read it in the session's time zone: the day a control stops passing
        # must not depend on that.
        if v is not None and v.tzinfo is None:
            raise ValueError("valid_until must include a timezone offset")
        return v


class PlanCreate(Strict):
    incident_id: Uuid | None = None
    action_type: str
    target_asset_ids: list[Uuid] = Field(min_length=1, max_length=50)
    rationale: str = Field(min_length=10, max_length=5000)
    supporting_evidence_ids: list[Uuid] = Field(default=[], max_length=100)
    simulation_run_ids: list[Uuid] = Field(default=[], max_length=10)    # recorded what-ifs the author cites as context
    expected_outcome: str = Field(min_length=5, max_length=2000)
    rollback_description: str = Field(min_length=5, max_length=2000)
    idempotency_key: str = Field(min_length=8, max_length=200)
    expires_in_minutes: int = Field(default=240, ge=5, le=60 * 24 * 7)


class PlanReview(Strict):
    decision: Literal["approve", "reject"]
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    comment: str | None = Field(default=None, max_length=2000)


class AgentRunCreate(Strict):
    task_type: Literal["incident_summary", "alert_triage"]
    incident_id: Uuid | None = None
    alert_id: Uuid | None = None


class QuestionIn(Strict):
    question: str = Field(min_length=1, max_length=500)


class ScenarioCreate(Strict):
    name: str = Field(min_length=3, max_length=200)
    disrupted_service_ids: list[Uuid] = Field(min_length=1, max_length=20)
    max_depth: int = Field(default=5, ge=1, le=10)
    seed: int = 0


Probability = Annotated[float, Field(ge=0.0, le=1.0)]
AssumedCost = Annotated[float, Field(gt=0.0, le=1e12)]


class OutageSimulationCreate(Strict):
    """A random-outage what-if over the declared dependency network. Every number here is the requester's assumption."""
    name: str = Field(min_length=3, max_length=200)
    asset_failure_probability: float = Field(ge=0.0, le=1.0)
    trials: int = Field(default=1000, ge=1, le=10000)
    seed: int = Field(default=0, ge=0, le=2**31 - 1)
    fixed_failure_ids: list[Uuid] = Field(default_factory=list, max_length=20)
    protected_asset_ids: list[Uuid] = Field(default_factory=list, max_length=20)
    protection_effectiveness: float = Field(default=1.0, ge=0.0, le=1.0)   # 1: a protected asset never fails
    protection_effectiveness_by_asset: dict[Uuid, Probability] = Field(default_factory=dict, max_length=20)   # overrides, protected assets only
    honor_redundancy: bool = True


class ProtectionOptionsCreate(Strict):
    """Rank single assets by how much assuming each protected lowers the simulated outage. All inputs are assumptions."""
    name: str = Field(min_length=3, max_length=200)
    asset_failure_probability: float = Field(ge=0.0, le=1.0)
    trials: int = Field(default=1000, ge=1, le=10000)
    seed: int = Field(default=0, ge=0, le=2**31 - 1)
    fixed_failure_ids: list[Uuid] = Field(default_factory=list, max_length=20)
    candidate_asset_ids: list[Uuid] = Field(default_factory=list, max_length=200)   # empty: every asset in the network
    honor_redundancy: bool = True
    set_size: Literal[1, 2] = 1                                      # rank single assets or pairs, exhaustively
    greedy_steps: int = Field(default=0, ge=0, le=5)                 # also build a set one asset at a time (not proven best)
    protection_effectiveness: float = Field(default=1.0, ge=0.0, le=1.0)
    protection_effectiveness_by_asset: dict[Uuid, Probability] = Field(default_factory=dict, max_length=200)   # overrides, candidates only
    # The requester's assumed cost of protecting an asset, in a unit of their choosing. Never read from anywhere else.
    assumed_cost_by_asset: dict[Uuid, AssumedCost] = Field(default_factory=dict, max_length=200)
    order_by: Literal["reduction", "reduction_per_cost"] = "reduction"
    cost_budget: AssumedCost | None = None      # only sets whose assumed cost fits are ranked; needs a cost for every candidate


class RuleReplay(Strict):
    """A candidate configuration to replay stored events against. It is never applied."""
    threshold: int = Field(ge=2, le=10000)
    window_seconds: int = Field(default=600, ge=60, le=86400)
    high_threshold: int | None = Field(default=None, ge=3, le=100000)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None


class DestinationReplay(Strict):
    """Input for one replay of the candidate destination rule. Used for that replay only; never stored or applied."""
    internal: list[Annotated[str, StringConstraints(min_length=2, max_length=50)]] = Field(min_length=1, max_length=50)
    allowed: list[Annotated[str, StringConstraints(min_length=2, max_length=50)]] = Field(default_factory=list, max_length=50)
    since: AwareDatetime | None = None
    until: AwareDatetime | None = None


class DestinationRuleSettings(Strict):
    """The tenant's settings of the rule ``unlisted-destination``. An empty internal list leaves the rule not configured."""
    internal_ranges: list[Annotated[str, StringConstraints(min_length=2, max_length=50)]] = Field(max_length=50)
    allowed_destinations: list[Annotated[str, StringConstraints(min_length=2, max_length=50)]] = Field(default_factory=list, max_length=50)
    expected_version: StrictInt = Field(ge=0)


class RuleProposalCreate(RuleReplay):
    """A candidate to put on record. The server replays it; the result is stored with these reasons."""
    rationale: str = Field(min_length=20, max_length=2000)


class RuleProposalReview(Strict):
    decision: Literal["approve", "reject"]
    comment: str | None = Field(default=None, max_length=2000)


class RetentionSettings(Strict):
    """Days to keep each kind of data. None keeps it for good. Lower bounds guard against typos."""
    events_days: int | None = Field(default=None, ge=30, le=3650)
    exports_days: int | None = Field(default=None, ge=30, le=3650)
    quarantine_resolved_days: int | None = Field(default=None, ge=7, le=3650)


class LegalHold(Strict):
    """Place (active) or release a legal hold. The reason is recorded in the audit log either way."""
    active: bool
    reason: str = Field(min_length=10, max_length=500)


class ExportCreate(Strict):
    incident_id: Uuid


# ---- compliance -----------------------------------------------------------------------------
HttpUrl = Annotated[str, StringConstraints(pattern=r"^https?://[^\s]+$", max_length=1000)]


class ControlIn(Strict):
    control_ref: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=5000)
    source_url: HttpUrl | None = None
    owner: str | None = Field(default=None, max_length=200)


class ObligationIn(Strict):
    obligation_ref: str = Field(min_length=1, max_length=100)
    obligation_version: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=500)
    kind: Literal["binding_law", "contract", "voluntary_framework", "internal_policy"]
    jurisdiction: str | None = Field(default=None, max_length=200)
    source_url: HttpUrl | None = None
    citation: str | None = Field(default=None, max_length=500)
    effective_date: date | None = None
    scope: str | None = Field(default=None, max_length=2000)
    owner: str | None = Field(default=None, max_length=200)
    requires: list[str] = Field(default=[], max_length=500)  # control_ref values of this catalog


class ComplianceImport(Strict):
    """One control catalog (a framework at one version) and the obligations that point at it."""
    framework: str = Field(min_length=1, max_length=200)
    framework_version: str = Field(min_length=1, max_length=50)
    data_label: Literal["synthetic", "imported"] = "imported"
    note: str | None = Field(default=None, max_length=2000)
    controls: list[ControlIn] = Field(default=[], max_length=2000)
    obligations: list[ObligationIn] = Field(default=[], max_length=500)


class ControlEvidenceLink(Strict):
    evidence_id: Uuid
    result: Literal["pass", "fail"]
    note: str | None = Field(default=None, max_length=2000)


class ControlAssets(Strict):
    asset_ids: list[Uuid] = Field(max_length=5000)


class ReviewDecision(Strict):
    decision: Literal["accept", "reject"]
    comment: str | None = Field(default=None, max_length=2000)


class ControlCountermeasureLink(Strict):
    """A D3FEND countermeasure this control is meant to implement, by its D3FEND id (for example D3-MFA)."""
    countermeasure: str = Field(min_length=3, max_length=60, pattern=r"^D3-[A-Za-z0-9-]+$")
    note: str | None = Field(default=None, max_length=1000)


class ControlExceptionCreate(Strict):
    reason: str = Field(min_length=10, max_length=2000)
    expires_at: datetime


class ObligationReview(Strict):
    applicability: Literal["applicable", "not_applicable"]
    rationale: str = Field(min_length=10, max_length=2000)
    reviewed_control_ids: list[Uuid] = Field(default=[], max_length=500)
