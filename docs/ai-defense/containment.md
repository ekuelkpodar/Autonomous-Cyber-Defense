# Local containment and recovery

One action exists: `pause_agent` (`packages/aigov/containment.py`, `pause-agent-1.0`).

## What a pause is

While a containment is applied and its lease has not ended, this service denies every request of that agent with
`agent_paused_by_containment` (policy `ai-authz-2026.12.3`, now `.4`). No demo tool runs, no call budget is used, no alert is
raised for those denials. The agent's own record is not changed.

It constrains only requests sent to this service. An agent that does not route its tool calls here is not affected,
and nothing outside the application is touched.

```mermaid
stateDiagram-v2
  [*] --> proposed: analyst, with alert and what-if
  proposed --> authorized: another person approves
  proposed --> rejected: another person rejects
  proposed --> withdrawn
  authorized --> withdrawn
  authorized --> applied: within 60 minutes, LOCAL_ENFORCE
  applied --> released: release, or close after the lease ended
  released --> verified: someone who did not apply it; both probes as expected
  released --> verification_failed: a probe contradicts
  verification_failed --> verified: run again
```

`lease_ended` and `authorization_expired` are derived when a record is read; they are not stored.

## Checks before a pause is applied

| Check | How |
|---|---|
| Tenant ownership | every lookup runs under row-level security; another tenant's alert, what-if or containment is "not found" |
| Permission | `ai.containment.operate` (analyst, tenant administrator) |
| Evidence | the alert must hold a denied request of this agent |
| Expected impact | a stored what-if of pausing exactly this agent must be named |
| Approval | by a person other than the proposer (`ai.containment.authorize`), not older than 60 minutes |
| Scope | one agent; lease 5 to 240 minutes |
| Impact and frequency budgets | at most 5 agents paused per tenant; at most 3 pauses of one agent in 24 hours |
| Mode | LOCAL_ENFORCE only |
| Rollback readiness | by construction: nothing was written that has to be written back |
| Record | every step is one audit entry naming the alert and the what-if |

## After it is applied

The request this agent was last allowed is evaluated again; it must now be denied by the pause. If it is not, the step
is rolled back. With no earlier allowed request the check says so and confirms nothing.

## Restore and verification

Release ends the pause at once; a lease that ends does the same without anyone acting (the decision compares the
lease with the time of the request). Verification is a separate step by a person who did not apply the containment.
Two stored requests are evaluated again, with nothing recorded, run or charged:

- one allowed before the pause: expected to be allowed;
- the denied request of the alert: expected to stay denied.

Both as expected is `verified`. A contradiction is `verification_failed` with the reason. A missing probe is
`insufficient`: the record stays `released`. Verification does not show that the agent itself works or that anything
outside the application changed.

## API

`GET /ai/containment/actions`, `GET /ai/containment`, `GET /ai/containment/{id}`, `POST /ai/containment`,
`POST /ai/containment/{id}/decision | withdraw | apply | release | verify`.

## Not built

The other actions of the catalog (disabling a tool for every agent, quarantine of a document or memory proposal,
spending limit, circuit breaker, restore of memory or an index, manual-review routing). They are listed by
`GET /ai/containment/actions` as not implemented and cannot be proposed.

## On the incident

`packages/aigov/response.py`, `GET /incidents/{id}/ai-response`, migration 0039, the card "AI response" on an incident.

A proposal names an incident, or is linked to the one open incident that already holds its alert (an exact join; with
none or several, nothing is linked). The incident must be open and hold the alert.

The stage is derived on every read from the incident's status and the containments that name it; nothing is stored:

| Stage | From |
|---|---|
| detected, investigating | the incident's own status, when no containment is under way |
| containment proposed | a proposal awaits a decision (its what-if is shown as an earlier step) |
| authorized | authorized, not applied |
| contained | a pause is in effect |
| recovering | the lease ended and no person has closed the pause yet |
| verifying | released, not verified, or a verification failed |
| recovered | verified |
| closed | the incident is closed |

With several containments the least advanced one decides. Each step shown is a stored fact with its time and person.

Closing: an incident that a containment names is refused closure (409) while a containment is undecided, authorized,
in effect, ended but not released, or released but not verified, and needs a disposition code from a fixed list
(confirmed policy violation, authorized activity, false positive, insufficient evidence, duplicate, exercise). A
failed verification does not block closing; the stage record then says no recovery was verified. Nothing closes an
incident automatically: not a verification, not the end of a lease, not the absence of new alerts. Incidents that no
containment names behave as before.

Not built: the directive's wider state list for incidents in general (triaged, false positive as a state), reopening,
and a response stage for anything other than a local pause.

## Suspending one delegation

Action `suspend_delegation` (`suspend-delegation-1.0`, migration 0040, policy `ai-authz-2026.12.4`). Narrower than a
pause: while it is applied and its lease has not ended, this service denies requests made under that delegation, or
under a grant derived from it, with `delegation_suspended_by_containment`. The agent's other delegations keep working,
and the delegation's own record is not changed (it is not revoked).

It follows the same order as a pause, with three differences:

- the evidence is an alert whose denied request was made under that delegation;
- the stored what-if is that delegation being unavailable (`revoked_delegation`), not the pause of the agent;
- the check at apply time also evaluates a request made under another delegation of the agent, when one is stored,
  and refuses the step if that request would be decided differently than before.

The budgets count both actions together (five in effect per tenant, three per agent in 24 hours), and an agent has
at most one open containment of either kind. In the console the form offers both once a denied request is chosen;
the suspension is offered only when that request named a delegation.

## Blocking one tool for one agent

Action `block_agent_tool` (`block-agent-tool-1.0`, migration 0050, policy `ai-authz-2026.12.7` at the time). Narrower than a pause
in another direction: while it is applied and its lease has not ended, this service denies the agent's requests that
name that tool, in any version, with `tool_blocked_for_agent_by_containment`. The agent's requests with other tools
are decided as before, every other agent keeps the tool, and neither the tool's nor the agent's record is changed.

It follows the same order as a pause, with these differences:

- the evidence is an alert whose denied request of the agent named that tool;
- the stored what-if is that tool being unavailable to that agent (`agent_tool_unavailable`, model `ai-whatif-1.2`). A
  what-if of the tool for every agent, or for another agent, is refused as not matching;
- the check at apply time also evaluates a stored request of the agent that named another tool, when there is one,
  and refuses the step if that request would be decided differently than before.

The budgets count all actions together, and an agent has at most one open containment of any kind. A denial by
the block uses no budget, runs nothing and raises no alert. Tests: `tests/test_ai_containment.py` (the whole order with
its refusals) and a generated test in `tests/test_ai_containment_properties.py` (drawn requests while a block is in
effect, against a tenant without it).

The read-only readiness list (`containment.readiness`, the `containment_readiness` specialist) names, for each delegation
and tool the alert's denied requests named, whether the what-if a narrower containment needs is stored. It suggests
neither action.

Denying a tool to every agent of a tenant (`disable_demo_tool` in the catalog) is not built: it is wider than a pause of
one agent and waits for an owner decision.

Still named and not implemented: disable demo tool (for every agent), quarantine document, quarantine memory revision,
enforce spending limit, circuit breaker, restore memory revision, restore vector index, route to manual review.

## Holding one agent's requests for review

Action `route_to_manual_review` (`route-to-manual-review-1.0`, migration 0051, policy `ai-authz-2026.12.8`, decision AD-12).
Softer than a pause. While it is applied and its lease has not ended:

- a request of the agent that this service would allow is answered `REQUIRE_REVIEW` with the reason
  `held_for_review_by_containment`. Nothing runs, no budget is charged and no alert is raised;
- the review is the existing one: a second person approves or rejects that one identical request, the requester cannot,
  and an approval releases it once when the agent asks again (`approved_after_review`). The next request is held again;
- a request that would be denied stays denied, with its own reason and its alert. The hold never softens a denial, and
  with a pause, suspension or tool block in effect as well, the harder one decides.

It follows the same order as a pause (evidence, what-if, another person's authorization, LOCAL_ENFORCE, lease, release,
verification by someone who did not apply it), and the agent's record is never written.

Its what-if: no scenario models a hold, because a hold makes no record unavailable. The proposal names the stored what-if
of pausing the agent, which is what would stop if nobody reviewed a held request: the most that could be lost, not what
the action does. The console says so where it is chosen.

Limits: a repeat of a request that already ran before the hold is held like any other (a pause would deny it), so a
retrying agent is not shown the earlier effect until the hold ends or a person approves. A review that was opened during the hold stays open after release until it is decided or expires (the agent's
next request is then allowed without it). If the request used for the check at apply time already holds a person's
approval, the check cannot show the effect and says so (`effect_confirmed: null`). Like every containment here it
constrains only requests sent to this service.

Tests: `tests/test_ai_containment.py` (the whole order; held, retried, denied, approved once, held again, released,
verified; another tenant untouched) and the generated decision test in `tests/test_ai_autonomy.py` (a hold turns an
allowed request into a held one unless a person approved it, and changes nothing else).

## Guards in the table

Two of the separation rules are also table constraints, so a row that breaks one cannot be stored by any code path:
the person who authorizes a containment is not the one who proposed it, and (migration 0048) the person who verifies
it is not the one who applied it. The service refuses both first, with `own_proposal` and `own_action`.
