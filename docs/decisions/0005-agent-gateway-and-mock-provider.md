# ADR 0005: Tool-less agent gateway with a deterministic mock provider

Status: accepted (2026-12-06)

**Decision.** All model interaction goes through `packages/agents/gateway.py`. The gateway receives a
request built by the server (tenant, evidence items already scoped by RLS, token budget, deadline) and
returns either a schema-valid, evidence-checked result or `review_required`. It has no tools: no
database handle, network client, shell or plan API. The only provider is a deterministic template
(`MockProvider`) that reads structured fields and never interpolates free text from evidence.

**Checks applied to every result.** Strict schema (unknown fields rejected); every claim cites at least
one evidence id from the request; hypotheses cite only request evidence; recommendations must be
registered, internal (R2 or lower), non-external action types; token budget; timeout. Any failure,
including provider unavailability, yields `review_required` with the reasons recorded.

**Why.** Model compliance is not a security boundary. Prompt-injection resistance here comes from
structure: instructions and evidence are separate fields, evidence is redacted before the call, nothing
acts on output automatically, and policy independently denies external actions.

**Consequences.** The summaries are plain templates. "Multi-agent" capabilities (055, 098) remain
planned. Adding a real provider requires: an approved provider and retention terms, redaction review,
an evaluation set comparing output with the deterministic baseline, and per-tenant egress policy.
