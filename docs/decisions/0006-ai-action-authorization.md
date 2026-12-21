# ADR 0006: Deterministic authorization of AI agent proposals, with a local demo adapter only

Status: accepted for the fixture slice (2026-12-20). Not reviewed for production use.

**Decision.** A proposed agent action is evaluated by a pure function (`packages/aigov/decide.py`) over facts
the server resolves from the tenant's own records: agent, pinned tool version, delegation chain, resource
classification, destination status, call budget. The request carries references only. Free text, model output,
tool descriptions and collector annotations are never an input. Every decision is stored append-only with the
policy version, the facts and a digest of the request.

The service runs in one of three modes, `OBSERVE` (default), `SHADOW` and `LOCAL_ENFORCE`. An unknown mode stops
startup. In `LOCAL_ENFORCE` an allowed request inserts one row with an in-process demo tool; nothing else can be
reached, and the mode is refused in production configuration. An `ALLOW` alone performs nothing.

**Why not extend the existing policy engine.** `packages/policy` decides plans drafted by people, by role and
action class. Agent proposals need different facts (delegation, classification, destination) and far higher
volume. The two share nothing at run time, so a change to one cannot loosen the other. Both stay in Python; OPA
is still not adopted (ADR 0003).

**Why not an enforcement proxy.** A real enforcement point would sit between an agent runtime and its tools and
would need credentials, a network position and a failure policy for real systems. That conflicts with the
read-only boundary and cannot be validated here. The demo adapter shows the decision path end to end without
claiming protection.

**Reviews.** `REQUIRE_REVIEW` creates a review bound to the request digest and the policy version. A different
person approves or rejects it. An approval releases one identical request once and expires after four hours; the
request is evaluated again when it is released, so a revoked grant or a prohibited action still denies it.

**Consequences.**
- Coverage is only what callers send. This is stated in the API (`/ai/mode`, `/ai/coverage`), the console and
  `docs/ai-governance.md`.
- The policy is code. There is no policy-editing endpoint, so no caller, and no model output, can write policy.
- Roles: no collector or policy-author role exists; `events.import`, `ai.inventory.write`, `ai.propose` and
  `ai.review` map to existing roles. Since owner decision D-13 a collector has a machine credential (a registered
  Ed25519 public key) with the role `machine_collector`, which may only send signed event batches. An agent runtime
  that asks for a decision is still a platform user.
- An agent is tied to an inventory asset so that alerts, incidents, plans and the dependency simulation work
  unchanged.
