# AI defense expansion: decisions

Decisions taken while implementing the directive of 2026-12-29. A decision marked **owner** follows from the directive's
own words; one marked **implementer** is a default the owner can change.

| ID | Decision | Kind | Why |
|---|---|---|---|
| AD-1 | Local containment is allowed: a reversible action whose whole effect is inside this application. The external read-only boundary is unchanged | owner (directive sections 3 and 24) | The repository rule "no execution states" predates the directive; the directive asks for "bounded, reversible containment within the demonstration environment" |
| AD-2 | A pause is a fact the decision reads (an applied containment whose lease has not ended), not a write to the agent's record | implementer | Restore then needs no write-back and no job: the lease ending is the restore, and it cannot be forgotten |
| AD-3 | Pause needs: an alert holding a denied request of the agent, a stored what-if of that pause, a second person's authorization not older than 60 minutes, LOCAL_ENFORCE. Lease 5 to 240 minutes. At most 5 agents paused per tenant and 3 pauses of one agent in 24 hours | implementer | Sections 22 and 24: evidence, simulation, approval, budgets against loops |
| AD-4 | Verification is by a person who did not apply the containment, and consists of re-evaluating two stored requests without recording them. A missing probe is "insufficient", not "verified" | implementer | "Recovery requires independent verification"; "missing evidence cannot become verified evidence" |
| AD-5 | A request denied because of a pause raises no alert | implementer | It is the containment working, already recorded as a decision and in the audit log; an alert per request would flood the queue |
| AD-6 | An incident is related to framework records only through the rule that raised its alert and that rule's reviewed or proposed links. No alert or event is mapped to an ATLAS technique directly | standing rule kept | `CLAUDE.md`: mapping an event or alert to an ATLAS technique needs its own owner decision; the directive also says never to fabricate mappings |
| AD-7 | Only `pause_agent` is implemented. The other eleven actions of section 24 are named in the catalog as not implemented and cannot be proposed | implementer | "Do not create empty modules"; each needs its own handler and test |
| AD-8 | AEGIS-T2A and the other related repositories are not read or changed from this session | constraint | They are outside the session's repository access; interoperability stays unverified |

## Open for the owner

- Denying a tool to every agent of a tenant (`disable_demo_tool`); see AD-11. The narrow form, one tool for one agent, is built.
- Whether a hold for review needs a what-if, and whether it may rest on weaker evidence than a pause; see AD-12.
- Whether an AI-01 alert (raised from a reported event, with no decision) may support a pause. Today it may not.
- Whether a pause should also be possible in SHADOW (it would then only change what "would" be decided).
- The numbers in AD-3.
- Whether the roles are right: analyst and tenant administrator propose, apply and release; approver and tenant
  administrator authorize; approver, auditor and tenant administrator verify.
- Putting a framework version in use is a script step by one operator; there is no second-person step.
- The list of disposition codes for closing an incident, and that closing is allowed after a failed verification.
- A proposal is linked to an incident automatically when exactly one open incident holds its alert.
- The lease and proposal budgets are shared between all four local actions.
- Foreign keys that include the tenant. Twice on 2026-12-30 a route stored an id it had not looked up (`POST /plans`,
  `POST /agent-runs`), and PostgreSQL accepted it because a foreign key is checked without row-level security. Both are
  fixed and swept for, but the check lives in each handler. Making the 61 foreign keys between tenant tables composite
  (`tenant_id, id`) would let the database refuse such a row whatever the handler does. Cost: a unique index on
  `(tenant_id, id)` per referenced table, every such constraint rebuilt in a migration (slow on the large tables), and
  `ON DELETE SET NULL` constraints need care. Not built: it changes the schema's conventions and is the owner's call.
- A plan that names an incident outside the tenant is still stored, as invalid, with the id it was asked for kept in its
  provenance (changed 2026-12-30 from storing the id in the plan's incident column). Refusing such a request outright
  would be the alternative.
- AD-9 below: no local containment for an agent on an OT or safety-critical asset.
- Delegation rate: a fixed 60-second window, at most 600 per minute, and in SHADOW a "would allow" counts toward it.
- Category mappings: analyst and tenant administrator propose, approver and tenant administrator review, either side
  may withdraw; ATT&CK and D3FEND records cannot be named.
- Collector figures: counts and the longest delay now cover the newest 5,000 events of each source, so the "Events"
  figure of a busy source is no longer a total. The event table's statistics are refreshed after 2% of rows changed.
- What evidence, if any, may support quarantining a document or a memory revision as a containment. Today nothing
  does (the autonomy table allows a containment only on a stored policy denial), so neither action is built.
- Whether AI records may become a layer of the network measures, and whether an AI risk score may exist at all. Both
  touch standing rules (a measure is not a risk score; no number that no query produced), so neither is built.
- AEGIS-T2A: the other repository is outside this session's access, so no adapter was written against it.
- Graph projection (optional): whether the edges of nodes with very many relationships should be written in one session
  to avoid the retries seen at 10,000 agents. The result is correct today; this would only be an optimization inside D-12.

## AD-9: an agent on an OT or safety-critical asset cannot be contained locally

Decided by the maintainers on 2026-12-29 from the standing rule that OT and safety-critical assets are observation
only. A pause denies every request of the agent; for an agent that runs on a protected asset the consequence is not
known to this application, so the autonomy ceiling there is A1 and a containment is refused at proposal and at
apply. Open for the owner: whether a second, stricter path (for example two authorizers) should exist for such agents.


## AD-10: changes made from defects that generated tests found (2026-12-29)

Made without an owner decision because each corrects behaviour that contradicted a rule already stated; listed here
so that the owner can reverse any of them.

- A repeat of a request that already ran is not denied for a used-up call budget (policy `ai-authz-2026.12.6`). Before,
  the request that used the budget's last call was denied when asked again, although the rule is that a retry runs
  nothing and is charged nothing. Every other check still applies to the repeat.
- A held request asked again under the same id by the same requester waits on its open review. Before, each repeat
  opened another review. Another requester still gets a review of their own.
- Rule evaluation and the component view look the inventory up by the names in use. Before, they compared with the
  first 5,000 rows read, so a larger tenant got wrong "not in the inventory" results.
- Open for the owner: `GET /ai/vendors` and `GET /ai/baselines` now return at most 200 entries per list unless `limit`
  says otherwise (up to 5,000), with totals. A caller that relied on the whole list in one answer must pass `limit`.
- Open for the owner: with a million decisions in the window the baselines take about a second. A kept daily count per
  agent would remove that; it is a new stored aggregate and was not built.

## AD-11: a third local containment, one tool for one agent (2026-12-30)

Decided by the maintainers under AD-1 (the directive authorizes local, reversible containment). The directive names
"disable demo tool". Of the two readings, the narrow one was built: `block_agent_tool` denies one agent's requests that
name one tool. It is narrower than the pause AD-1 already allows, follows the same order (evidence, what-if, a second
person, LOCAL_ENFORCE, lease, release, verification) and writes neither the tool's nor the agent's record.

- The what-if it names is `agent_tool_unavailable` (model `ai-whatif-1.2`): that tool taken from that agent's delegations
  only. The first version of the action used the tenant-wide `tool_unavailable`; the exact scenario replaced it the same day.
- Open for the owner: the wide reading (`disable_demo_tool`, a tool denied to every agent of the tenant). It affects
  agents the evidence does not name, so its evidence rule, budget and verification are the owner's to set.
- Open for the owner: whether the per-tenant and per-agent budgets should count the actions separately.

## AD-12: a fourth local containment, holding one agent's requests for review (2026-12-30)

Decided by the maintainers under AD-1. The directive names "route to manual review" among the local actions.
`route_to_manual_review` is softer than the pause AD-1 already allows: what this service would allow for the agent waits
for a second person (the existing review of one identical request), and what it would deny stays denied. Same order as a
pause, same budgets, autonomy level A4, no write to the agent's record. Policy `ai-authz-2026.12.8`, migration 0051.

- No what-if models a hold. The proposal names the what-if of pausing the agent (the most that could be lost) and every
  view words it so. Open for the owner: whether a hold should need a what-if at all.
- Open for the owner: whether a hold may be proposed on weaker evidence than a pause (today: the same, an alert that
  holds a denied request of the agent).
