"""Strict contracts for AI governance: inventory import, runtime events, proposals and reviews.

Everything a caller sends is a claim. Tenant, collector, ingestion time, classification, destination status
and the applicable policy are set or resolved by the server and are not fields here.
"""
import uuid
from typing import Annotated, Any, Literal

from pydantic import AwareDatetime, Field, StrictBool, StrictInt, StringConstraints, field_validator, model_validator

from packages.domain.contracts import Strict

Ref = Annotated[str, StringConstraints(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")]
Short = Annotated[str, StringConstraints(min_length=1, max_length=300)]
Sha = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Classification = Literal["public", "internal", "restricted"]
Label = Literal["synthetic", "imported"]

AI_EVENT_SCHEMA = "ai.event.v1"
EVENT_TYPES = ("run.started", "run.ended", "model.invoked", "document.retrieved", "memory.write_requested",
               "tool.requested", "policy.decided", "tool.result_observed", "usage.recorded", "identity.changed",
               "artifact.changed", "sensor.heartbeat")
MAX_BATCH = 2_000


class AgentIn(Strict):
    external_id: Ref
    name: Short
    asset_external_id: Ref                      # the workload in the inventory
    identity_external_id: Ref | None = None     # its workload identity, if the inventory has one
    owner: Short | None = None
    purpose: Short | None = None
    environment: Short | None = None
    status: Literal["active", "suspended", "retired"] = "active"
    approval_state: Literal["approved", "pending", "revoked"] = "pending"
    model_provider: Short | None = None
    model_name: Short | None = None
    model_version: Short | None = None


class ToolIn(Strict):
    external_id: Ref
    tool_version: Annotated[str, StringConstraints(min_length=1, max_length=50)]
    name: Short
    server_ref: Ref | None = None
    manifest_sha256: Sha
    actions: list[Ref] = Field(min_length=1, max_length=50)
    status: Literal["approved", "pending", "suspended"] = "pending"


class ResourceIn(Strict):
    external_id: Ref
    name: Short
    kind: Short
    classification: Classification | None = None     # None: not known, which denies


class DestinationIn(Strict):
    external_id: Ref
    name: Short
    kind: Short
    status: Literal["approved", "reviewable", "unapproved"]
    max_classification: Classification = "public"


class DelegationIn(Strict):
    external_id: Ref
    agent: Ref
    delegator_ref: Ref
    delegator_identity_external_id: Ref | None = None
    parent: Ref | None = None
    task_ref: Ref
    purpose: Short | None = None
    allowed_actions: list[Ref] = Field(max_length=50)
    allowed_tools: list[Ref] = Field(max_length=50)
    resource_refs: list[Ref] = Field(default=[], max_length=200)
    destination_refs: list[Ref] = Field(default=[], max_length=200)
    classification_ceiling: Classification = "public"
    starts_at: AwareDatetime
    expires_at: AwareDatetime
    max_depth: int = Field(default=1, ge=1, le=5)
    budget_calls: int = Field(default=20, ge=0, le=100_000)
    max_calls_per_minute: StrictInt | None = Field(default=None, ge=1, le=600)   # optional rate: allowed requests in any 60 seconds


class AiInventoryImport(Strict):
    data_label: Label
    agents: list[AgentIn] = Field(default=[], max_length=500)
    tools: list[ToolIn] = Field(default=[], max_length=500)
    resources: list[ResourceIn] = Field(default=[], max_length=2_000)
    destinations: list[DestinationIn] = Field(default=[], max_length=2_000)
    delegations: list[DelegationIn] = Field(default=[], max_length=2_000)


class AiEventIn(Strict):
    """One runtime event. Only these fields are stored: no prompt, no document body, no tool argument values."""
    schema_version: str
    event_id: Ref
    source_id: Ref
    event_type: str
    occurred_at: AwareDatetime
    trace_id: Ref | None = None
    run_id: Ref | None = None
    parent_run_id: Ref | None = None
    request_id: Ref | None = None
    agent_ref: Ref | None = None
    task_ref: Ref | None = None
    delegation_ref: Ref | None = None
    tool_ref: Ref | None = None
    tool_version: Annotated[str, StringConstraints(min_length=1, max_length=50)] | None = None
    action: Ref | None = None
    resource_ref: Ref | None = None
    destination_ref: Ref | None = None
    document_ref: Ref | None = None
    trust_label: Literal["trusted", "untrusted", "unknown"] | None = None
    # A collector's own note that a retrieved document carries text addressed to the agent. Advisory only:
    # no decision reads it.
    content_flags: list[Literal["conflicting_instructions"]] = Field(default=[], max_length=4)
    model_version: Short | None = None
    provider_ref: Ref | None = None
    reported_outcome: Literal["allowed", "denied", "review_required", "completed", "failed", "unknown"] | None = None
    tokens: int | None = Field(default=None, ge=0, le=10**9)
    evidence_refs: list[Ref] = Field(default=[], max_length=20)

    @field_validator("schema_version")
    @classmethod
    def _sv(cls, v: str) -> str:
        if v != AI_EVENT_SCHEMA:
            raise ValueError("unsupported schema_version")
        return v

    @field_validator("event_type")
    @classmethod
    def _et(cls, v: str) -> str:
        if v not in EVENT_TYPES:
            raise ValueError("unsupported event_type")
        return v


class AiIntakeSettingsIn(Strict):
    """Whether this tenant refuses unsigned AI event batches."""
    require_signed_batches: StrictBool
    expected_version: StrictInt = Field(ge=0)


class ContainmentIn(Strict):
    """A proposal to pause one agent locally. It names its evidence and the stored what-if; it applies nothing."""
    action: Literal["pause_agent", "suspend_delegation", "block_agent_tool", "route_to_manual_review"]
    agent_ref: Ref
    delegation_ref: Ref | None = None          # required for suspend_delegation, refused otherwise
    tool_ref: Ref | None = None                # required for block_agent_tool, refused otherwise
    alert_id: uuid.UUID
    simulation_id: uuid.UUID
    incident_id: uuid.UUID | None = None
    reason: Annotated[str, StringConstraints(min_length=1, max_length=1000, strip_whitespace=True)]
    lease_minutes: StrictInt = Field(ge=5, le=240)
    idempotency_key: Ref


class ContainmentDecision(Strict):
    decision: Literal["approve", "reject"]
    comment: Annotated[str, StringConstraints(max_length=1000)] | None = None
    expected_version: StrictInt = Field(ge=1)


class ContainmentStep(Strict):
    expected_version: StrictInt = Field(ge=1)


class AiExportIn(Strict):
    """How many days back the records with a time are taken from."""
    days: StrictInt = Field(default=30, ge=1, le=366)


class AiEventBatch(Strict):
    # Items are validated one by one so a malformed record is quarantined and the rest are kept.
    events: list[dict] = Field(min_length=1, max_length=MAX_BATCH)


class MachineCredentialIn(Strict):
    """A collector's or an agent runtime's Ed25519 public key (32 raw bytes, base64). The private key is never sent here.
    An agent runtime credential names the one agent it may ask decisions for."""
    name: str = Field(min_length=1, max_length=120)
    public_key: str = Field(min_length=44, max_length=44)
    kind: Literal["collector", "agent_runtime"] = "collector"
    agent_ref: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = None


class ProposalIn(Strict):
    """An agent's proposed action. References only: argument values are never sent here."""
    request_id: Ref
    run_id: Ref | None = None
    agent_ref: Ref
    task_ref: Ref | None = None
    delegation_ref: Ref | None = None
    tool_ref: Ref
    tool_version: Annotated[str, StringConstraints(min_length=1, max_length=50)]
    manifest_sha256: Sha | None = None
    model_version: Short | None = None
    action: Ref
    resource_ref: Ref | None = None
    destination_ref: Ref | None = None
    evidence_refs: list[Ref] = Field(default=[], max_length=20)


class AiReviewDecision(Strict):
    decision: Literal["approve", "reject"]
    comment: Annotated[str, StringConstraints(max_length=1000)] | None = None
    expected_version: int = Field(ge=1)


# ---- documents, retrieval, memory, components (metadata only: no body, text, prompt or model file) ----
class DocumentIn(Strict):
    external_id: Ref
    doc_version: Annotated[str, StringConstraints(min_length=1, max_length=50)]
    source_ref: Short
    trust_label: Literal["trusted", "untrusted", "unknown"] = "unknown"
    classification: Classification | None = None
    allowed_agents: list[Ref] = Field(default=[], max_length=200)
    content_sha256: Sha | None = None


class DocumentImport(Strict):
    data_label: Label
    documents: list[DocumentIn] = Field(min_length=1, max_length=500)


class RetrievalCheckIn(Strict):
    request_id: Ref
    run_id: Ref | None = None
    agent_ref: Ref
    delegation_ref: Ref | None = None
    document_refs: list[Ref] = Field(min_length=1, max_length=50)


class MemoryProposalIn(Strict):
    """A proposed memory revision. The text itself is not sent: a digest of it and where it came from are."""
    subject_ref: Ref
    task_ref: Ref
    memory_key: Ref
    kind: Literal["fact", "preference", "task_note"]
    content_sha256: Sha
    agent_ref: Ref
    run_id: Ref | None = None
    source_kind: Literal["document", "tool_result", "person", "agent_inference"]
    source_refs: list[Ref] = Field(default=[], max_length=20)
    ttl_days: int = Field(default=30, ge=1, le=365)
    data_label: Label = "imported"


class MemoryRollbackIn(Strict):
    subject_ref: Ref
    task_ref: Ref
    memory_key: Ref
    to_revision: int = Field(ge=1)


class ComponentIn(Strict):
    external_id: Ref
    comp_version: Annotated[str, StringConstraints(min_length=1, max_length=50)]
    kind: Literal["model", "prompt_template", "embedding", "dataset", "tool_manifest", "package", "vector_index", "pipeline", "inference_endpoint"]
    name: Short
    supplier: Short | None = None
    digest_sha256: Sha | None = None
    license: Annotated[str, StringConstraints(min_length=1, max_length=100)] | None = None
    training_provenance: Short | None = None
    evaluated_at: AwareDatetime | None = None
    depends_on: list[Ref] = Field(default=[], max_length=100)
    used_by_agents: list[Ref] = Field(default=[], max_length=100)
    sbom_bom_ref: Short | None = None


class ComponentImport(Strict):
    data_label: Label
    components: list[ComponentIn] = Field(min_length=1, max_length=500)


class MlBomIn(Strict):
    """An operator-supplied CycloneDX JSON document (ML-BOM route) or SPDX 3.0.1 JSON-LD document (SPDX AI route).
    Only its machine-learning components or AI and dataset packages are read."""
    data_label: Label
    document: dict[str, Any]


class CloudLinkIn(Strict):
    """A person's statement that an agent runs on, or uses, a listed cloud resource."""
    resource_id: uuid.UUID
    agent_id: uuid.UUID
    relation: Literal["runs_on", "uses"]


class CloudExportIn(Strict):
    """An operator-supplied cloud listing. ``exported_at`` is the operator's statement of when it was taken."""
    format: Literal["aws-tagging", "azure-resources", "gcp-assets"]
    data_label: Label
    exported_at: AwareDatetime
    owner_tag: Annotated[str, StringConstraints(min_length=1, max_length=128)] | None = None
    document: dict[str, Any] | list[Any] | str


class LinkReviewIn(Strict):
    rule: Annotated[str, StringConstraints(min_length=1, max_length=50)]
    framework: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    item: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    decision: Literal["accepted", "rejected"]
    reason: Annotated[str, StringConstraints(min_length=10, max_length=500)]


class CategoryMappingIn(Strict):
    category_id: Annotated[str, StringConstraints(pattern=r"^AIS-[0-9]{2}$")]
    framework: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    item: Annotated[str, StringConstraints(min_length=1, max_length=100)]
    reason: Annotated[str, StringConstraints(min_length=10, max_length=500)]


class CategoryStatementIn(Strict):
    category_id: Annotated[str, StringConstraints(pattern=r"^AIS-[0-9]{2}$")]
    owner: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = None
    residual_risk: Literal["not_assessed", "low", "medium", "high"] = "not_assessed"
    not_applicable: bool = False
    reason: Annotated[str, StringConstraints(min_length=10, max_length=500)]


class CategoryMappingReview(CategoryMappingIn):
    decision: Literal["accepted", "rejected"]


class ComponentApproval(Strict):
    decision: Literal["approve", "revoke"]
    digest_sha256: Sha
    expected_version: int = Field(ge=1)


class WhatIfScenario(Strict):
    kind: Literal["paused_agent", "revoked_delegation", "identity_unavailable", "destination_unavailable", "tool_unavailable",
                  "agent_tool_unavailable", "stale_retrieval_index"]
    ref: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    agent_ref: Ref | None = None               # for agent_tool_unavailable: the agent that loses the tool named by ref

    @model_validator(mode="after")
    def _agent_only_for_its_kind(self) -> "WhatIfScenario":
        if (self.kind == "agent_tool_unavailable") != (self.agent_ref is not None):
            raise ValueError("agent_ref is required for agent_tool_unavailable and refused for every other kind")
        return self


class WhatIfIn(Strict):
    scenario: WhatIfScenario
    snapshot_id: uuid.UUID | None = None
    at: AwareDatetime | None = None      # the moment validity is judged at; defaults to the snapshot's time, or now


class SnapshotIn(Strict):
    label: Annotated[str, StringConstraints(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$")]
