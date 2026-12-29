# Specialists added for the AI defense work

`packages/aigov/specialists.py` (`specialists-1.1`), `tests/test_ai_specialists.py`. Console: AI activity, Governance,
Specialists. The registry and its rules are described in [../ai-governance.md](../ai-governance.md).

A specialist is a named, read-only function with typed inputs, a time budget and one audit entry per run. It is not an
agent: it calls no model, no network and no other specialist, and its result is a suggestion from recorded data.
Twenty are listed; seventeen run a tested handler and three say why they cannot.

| Specialist | What it returns | Input |
|---|---|---|
| `risk_coverage_review` | The risk categories no control addresses, and those whose records this tenant has not sent, with the per-dimension counts | none |
| `containment_readiness` | For one alert: each agent with a denied request it holds, whether a stored what-if exists, whether a containment is open, the asset's class and the autonomy ceiling in each mode | alert id |
| `response_status` | Where an incident's response stands and what stands in the way of closing it | incident id |
| `framework_versions` | Stored ATLAS versions and which is in use | none |
| `cloud_evidence` | Accounts and counts from imported cloud listings with the age of each export (was listed as unavailable before the listing import existed) | none |

## Containment readiness is not a proposal

It lists the facts the proposal check reads. It proposes nothing, stores nothing, and nothing that decides reads its
answer. An alert that holds no denied request lists no agent: such an alert cannot support a containment. A person
still proposes, another authorizes, and a third step verifies.

## Not available

`threat_summaries`, `mitigation_planning` and `executive_summaries` have no handler: there is no threat reporting to
summarize, a plan is written by a person by design, and no summary generator exists. Most of the forty roles the
directive names have no entry at all; an entry is added only with a handler and a test.
