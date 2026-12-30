# Autonomy table

`packages/aigov/autonomy.py` (`ai-autonomy-2026.12.3`), `GET /ai/autonomy`, `tests/test_ai_autonomy.py`.

How far this application may go by itself, as one table. A level limits the application's own behaviour; it is not a
score and says nothing about an agent.

| Level | Meaning | Exists |
|---|---|---|
| A0 | observe only: store what is sent | yes |
| A1 | analyse stored records with read-only rules, baselines and specialists | yes |
| A2 | hold a typed proposal a person made | yes |
| A3 | deny or hold a request sent to this service, by the deterministic policy | yes |
| A4 | apply a reversible, lease-bound local containment that one person proposed and another authorized | yes |
| A5 | a local action with no person's authorization | no, by design |
| A6 | a change outside this application | no, by design |

## The ceiling

`ceiling(evidence, mode, safety_class)` returns the highest level allowed and the reason for every cap:

| Input | At most |
|---|---|
| evidence is a stored policy denial | A4 |
| evidence is a read-only rule's finding | A2 |
| evidence is a reported event, an anomaly, or none | A1 |
| mode LOCAL_ENFORCE | A4 |
| mode SHADOW or OBSERVE | A2 |
| the agent's asset is OT or safety-critical | A1 |
| an input the table does not know | the most restrictive value |

Containment asks the table twice: when a containment is proposed (for the asset) and when it is applied (asset and
mode, because the asset may have been reclassified in between). An agent on an OT or safety-critical asset cannot be
paused, have a delegation suspended, have a tool blocked or have its requests held for review here: `409 autonomy_ceiling`. Denials at the decision point (A3) are not gated
by the table; a denial is always the safe direction for this service.

## Properties checked

`tests/test_ai_autonomy.py` uses generated inputs:

- no input reaches A5 or A6; an unknown mode gives A0, unknown evidence or safety class at most A1;
- weaker evidence, a less enforcing mode, or a protected asset never gives a higher level;
- no implemented action is allowed on a protected asset in any combination;
- every implemented containment action has a level, and nothing else does;
- over generated decision facts (600 cases a run): a paused agent, a suspended delegation or a blocked tool is never allowed, a
  prohibited action is never allowed, an allow always rests on an active approved agent, an approved tool and a
  grant in force for that agent and action, and applying a containment can only turn an outcome into a denial.

## Limits

- The evidence kinds are a fixed list. Only "policy denial" can support a containment, which is what the proposal
  check already required; the table states it rather than adding a new input.
- The safety class is the tenant's own label on the asset the agent is recorded as running on.
- Whether an agent on a protected asset should be containable at all is the owner's choice; the present answer is no.
