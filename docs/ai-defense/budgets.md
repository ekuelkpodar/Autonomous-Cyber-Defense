# Budgets on a delegation

`packages/aigov/decide.py`, `packages/aigov/service.py`, migration 0041; the policy in force is `ai-authz-2026.12.8`.

A delegation carries two limits, both decided by this service from its own records:

| Limit | Field | Denial |
|---|---|---|
| total allowed calls over the delegation's life | `budget_calls` (existing) | `budget_exhausted` |
| allowed requests in any 60 seconds | `max_calls_per_minute`, optional, 1 to 600 | `rate_limit_exceeded` |

The rate is off unless a delegation states one. Along a chain of grants the strictest stated rate applies. The count
is of other requests this service allowed under the named delegation in the last 60 seconds, each request id once: a
repeat of a request is not a new call. A denied request uses no budget, runs nothing and raises no alert. The window
is judged at the decision; no job resets anything.

A delegation that states a rate is locked while a request under it is decided, so two requests at the same moment
cannot both be the last one the rate allows (a test sends six at once at a rate of two and gets exactly two allowed).
Requests under a delegation without a rate are not serialized by this.

The stated rate is part of the delegation's recorded limits in its history.

## Limits

- Requests sent to this service only. An agent that calls a tool directly is not limited.
- Calls only. Tokens, cost, time spent and concurrency are not recorded and not limited.
- The rate counts requests that named this delegation. A grant derived from a rate-limited grant has the same rate
  applied to its own requests; the two are not added together.
- In SHADOW a request that "would be allowed" counts toward the rate, so SHADOW shows what enforcement would do.

## A repeat of a request that used the last call

Since policy `ai-authz-2026.12.6`. A request that is asked again under the same id with the same content is decided
again and runs nothing again. Before this version, when the first answer had used the last call of the budget, the
repeat was denied as `budget_exhausted`, although it asked for no further call. Now the budget
check does not apply to a request whose demo-tool effect is already stored; every other check (delegation still
valid, tool, destination, pause, rate) is made again and can still deny it. A generated test found this
(`tests/test_ai_decision_properties.py`).

## A held request asked again

A request held for review that is asked again under the same id by the same requester, while its review is still
open, waits on that review: the answer names the same review and no second one is opened (migration 0047 adds the
index for that lookup). Before, every repeat opened another review, so a retrying agent could fill the queue. The
same request from another requester still gets a review of its own, so nobody decides a request they asked.
