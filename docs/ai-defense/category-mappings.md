# Mappings from a risk category to a framework record

`packages/aigov/mappings.py`, migration 0042, `GET/POST /ai/coverage/mappings`, `tests/test_ai_mappings.py`.
Console: AI governance, Governance, Risk coverage, open a category.

The platform ships no mapping between its own risk categories and a framework record: writing one from two titles
would be inventing it. A tenant can state its own.

1. A person (analyst or tenant administrator) states that a category relates to one record of a framework listed
   here, with a reason. Only identifiers in the list in use can be named. The mapping is **proposed**.
2. Another person (approver or tenant administrator) **accepts** or **rejects** it, with a reason. The person who
   proposed it cannot.
3. Either can **withdraw** a proposed or accepted mapping. It can be stated again afterwards.

Every step is a row; none is changed or deleted. Each row keeps the category list version, the catalog version and
the framework version it was stated for. On read a mapping is flagged when:

- the list in use no longer holds the record (kept and flagged, never dropped or re-pointed; it cannot be accepted);
- it was stated for another version of the framework;
- it was stated for an earlier category list.

## What a mapping is not

It is two people's opinion. It is not evidence, not conformance with a framework and not coverage, and no rule,
decision, score or coverage state reads it (a test checks which modules name the table).

## Limits

- ATT&CK and D3FEND records cannot be named: they are loaded as reference data elsewhere, not in this list.
- NIST AI RMF is listed by its four functions only, so only those can be named.
- At most 2,000 mappings are read for one tenant; beyond that the answer says it is not complete.
- The mappings are not in the AI export bundle.

## A tenant's own statement about a category

`GET/POST /ai/coverage/statements` (migration 0046). An approver or tenant administrator can record, for one category,
an owner, a residual-risk rating (`not_assessed`, `low`, `medium`, `high`) or that the category does not apply to the
tenant, always with a reason. A later statement is a new row; the newest is shown in the category's detail with who
stated it and when.

It is one person's statement. It is not an assessment by the platform, it changes none of the derived states or
counts (a test compares them before and after), "not applicable" hides nothing, and no rule, decision or score reads
it. Console: the category's detail shows the newest statement, and approvers and tenant administrators get a form below it.
