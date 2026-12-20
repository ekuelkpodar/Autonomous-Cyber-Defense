from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

OUTPUT_SCHEMA_VERSION = "agent-result-1.1"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EvidenceItem(Strict):
    id: str
    kind: str
    data: dict[str, Any]  # untrusted content: never interpreted as instructions


class AgentRequest(Strict):
    tenant_id: str            # assigned by the server from the session, never by the caller
    request_id: str
    actor_id: str
    task_type: Literal["incident_summary", "alert_triage", "grounded_answer"]
    question: str | None = Field(default=None, max_length=500)   # untrusted text, never instructions
    allowed_read_scope: list[str]
    evidence_ids: list[str]
    evidence: list[EvidenceItem]
    budget_tokens: int = Field(default=4000, ge=1, le=20000)
    deadline_seconds: float = Field(default=10.0, gt=0, le=60)
    model_policy: Literal["mock-only", "approved-provider"] = "mock-only"


class Assertion(Strict):
    """One structured fact a claim rests on: this field of this cited record holds this value, in the revision
    of the record the provider was given (named by its digest). The server checks every part against its own copy."""
    evidence_id: str
    field: str = Field(min_length=1, max_length=100)
    value: str | int | float | bool
    record_digest: str = Field(min_length=64, max_length=64)


class Claim(Strict):
    text: str = Field(max_length=2000)
    evidence_ids: list[str]
    assertions: list[Assertion] = Field(default=[], max_length=20)


class Hypothesis(Strict):
    text: str = Field(max_length=2000)
    supporting_evidence_ids: list[str] = []
    contradicting_evidence_ids: list[str] = []


class AgentOutput(Strict):
    """What a provider must return. Anything else is rejected."""
    summary: str = Field(max_length=5000)
    claims: list[Claim] = Field(max_length=50)
    hypotheses: list[Hypothesis] = Field(default=[], max_length=20)
    uncertainties: list[str] = Field(default=[], max_length=20)
    recommendation_ids: list[str] = Field(default=[], max_length=10)
    output_schema_version: str


class AgentResult(Strict):
    status: Literal["completed", "review_required"]
    output: AgentOutput | None
    provider: str
    model: str | None
    tokens_used: int
    problems: list[str] = []
