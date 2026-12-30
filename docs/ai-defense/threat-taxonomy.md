# AI risk taxonomy and coverage

`packages/aigov/domains.py` (`ai-domains-2026.12.4`), `GET /ai/coverage/domains`, console: AI activity, Governance,
Risk coverage.

## What it is

Twenty domains with four risk categories each. It is the maintainers' own engineering taxonomy, not a published
framework, and a category carries no official identifier. Listing a category detects and prevents nothing.

## How a state is derived

Nobody types a state per category. A category names **controls**: things the platform does, each with the test file
or rule that shows it, its deployment mode and its limitation. On every read:

| Dimension | State |
|---|---|
| catalog | `MAPPED` for all 80: listed, nothing more |
| mapping | `MAPPED` when a rule among the controls has a link to a published framework (the link's own review state is shown); else `UNMAPPED` |
| telemetry | `IMPLEMENTED` when the platform can receive the kinds of record the category needs; else `UNMAPPED` |
| detection, prevention, containment, recovery | the best state among the category's controls of that dimension; none is `UNMAPPED` |
| evaluation | `FIXTURE_TESTED` when a control is tested; tests use synthetic records only |
| operational approval | `UNKNOWN` for all 80: no approval for operation is recorded anywhere |

No control may claim more than `FIXTURE_TESTED`; a rule that is not evaluated gives `PLANNED`. A test checks that every
evidence file exists, every rule exists, every control is used and no state exceeds the ceiling.

## Figures at this version

Each against 80. There is deliberately no single percentage. Version `.4` added two controls (a tool blocked for one
agent, an agent's requests held for review) to categories that already had a containment control, so no figure changed.

| Dimension | Tested on fixtures | Nothing |
|---|---|---|
| detection | 26 | 54 |
| prevention | 25 | 55 |
| containment | 9 | 71 |
| recovery | 11 | 69 |
| records receivable | 39 | 41 |
| framework links (through rules) | 18 | 62 |

Whole domains have nothing: training data, model confidentiality, adversarial machine learning, multimodal,
distributed AI, robotics. The platform receives no prompts, model input or output, training data or sensor data, by
design or for lack of a source, and says so per category.

## Per tenant

The answer also says which kinds of record the tenant has sent at all. A control that is tested here has still seen
nothing for a tenant that sent no such records; the category then reads "No such records sent".

## Not recorded

Owner, residual risk and operational approval per category; promotion with evidence per tenant; `NOT_APPLICABLE` with
a justification. The autonomy level shown is derived from what is tested (containment, else prevention, else
detection, else observe only), not set by a person.
