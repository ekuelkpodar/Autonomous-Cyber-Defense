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

- Whether an AI-01 alert (raised from a reported event, with no decision) may support a pause. Today it may not.
- Whether a pause should also be possible in SHADOW (it would then only change what "would" be decided).
- The numbers in AD-3.
- Whether the roles are right: analyst and tenant administrator propose, apply and release; approver and tenant
  administrator authorize; approver, auditor and tenant administrator verify.

## AD-9: an agent on an OT or safety-critical asset cannot be contained locally

Decided by the maintainers on 2026-12-29 from the standing rule that OT and safety-critical assets are observation
only. A pause denies every request of the agent; for an agent that runs on a protected asset the consequence is not
known to this application, so the autonomy ceiling there is A1 and a containment is refused at proposal and at
apply. Open for the owner: whether a second, stricter path (for example two authorizers) should exist for such agents.

