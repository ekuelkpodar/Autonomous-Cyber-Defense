# ADR 0003: Deterministic Python policy engine (OPA/Rego not adopted)

Status: accepted (2026-12-06); **confirmed by the project owner on 2026-12-07** as the chosen policy
engine, not a stopgap. Deviation from the specification default.

**Context.** The specification's default is OPA/Rego, default deny, independent of LLM output. No OPA
binary was available to run or test policies in the authoring environment, and shipping untested Rego
would violate the rule against claiming unverified components.

**Decision.** Implement policy as pure functions in `packages/policy/engine.py`: `authorize(role,
permission)` and `evaluate_plan(...)`. Inputs are server-side facts only. Every decision returns
`allow`, the `rule` that fired, a reason and the `policy_version`, and is written to the audit log.
Unknown permissions, roles and action types are denied.

**Why.** The required properties (default deny, independence from model output, versioned decisions,
positive and negative tests) are met and covered by `tests/test_policy_plans.py`. The decision record
shape matches what an OPA query would return, so the engine can be swapped behind the same two functions.

**Consequences.** Policy changes are code changes with code review, not signed bundles. Policy is in the
same process as the API; a policy "outage" cannot occur separately, so the specified
"policy outage denies action" behaviour is trivially true and untested as a distinct failure mode.

**Revisit only if** external policy governance, signed bundles, or tenant-authored policy becomes a
requirement. There is no planned migration to OPA.
