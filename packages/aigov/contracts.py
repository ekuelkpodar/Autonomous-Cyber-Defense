"""Strict contracts for AI governance: inventory import, runtime events, proposals and reviews.

Everything a caller sends is a claim. Tenant, collector, ingestion time, classification, destination status
and the applicable policy are set or resolved by the server and are not fields here.
"""
from typing import Annotated, Literal

from pydantic import AwareDatetime, Field, StringConstraints, field_validator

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


class AiEventBatch(Strict):
    # Items are validated one by one so a malformed record is quarantined and the rest are kept.
    events: list[dict] = Field(min_length=1, max_length=MAX_BATCH)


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
