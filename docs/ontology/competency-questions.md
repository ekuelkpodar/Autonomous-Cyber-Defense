# Competency questions

A competency question is something the ontology must be able to answer. Each one below is a SPARQL
query in `ontologies/competency_questions.yaml` with the answer expected on the example data in
`ontologies/examples/valid.ttl`. `make ontology-validate` runs them all; a test also runs several on
a seeded tenant. The API runs none of them and accepts no SPARQL.

| ID | Module | Question |
|---|---|---|
| CQ-01 | asset | Which assets does the tenant have, and what is each one's safety class? |
| CQ-02 | vulnerability | Which open findings refer to a vulnerability listed as known exploited, and on which asset? |
| CQ-03 | vulnerability | Is any finding recorded as anything other than an inference? (must be none) |
| CQ-04 | service | Which business services does an asset support, directly or through declared dependencies? |
| CQ-05 | service | Which declared dependencies have no stated alternative? |
| CQ-06 | control | Which controls in scope for an asset do not have a pass status? |
| CQ-07 | evidence | Which evidence items support or contradict which control, and with what digest? |
| CQ-08 | core | How many relationships of each kind of claim does the export contain? |
| CQ-09 | core | Does every tenant record belong to the one tenant of the export? (violations must be none) |
| CQ-10 | asset | Which operational-technology or safety-critical assets have an open finding? |
| CQ-11 | control | Which obligations has nobody reviewed for applicability yet? |
| CQ-12 | control | For each applicable obligation, which controls does it require, what is each control's evidence status, and which assets are in that control's scope? |
| CQ-13 | identity | Which identities does the inventory document as entitled to an operational-technology or safety-critical asset? |
| CQ-14 | detection | Which open alerts resemble which technique according to their rule, on which asset, and what kind of claim is that? |
| CQ-15 | detection | Which incidents group an alert on an asset that supports a business service, and which service? |
| CQ-16 | detection | Is any alert recorded as anything other than an inference? (must be none) |

Not answerable yet, because the records are not mapped: questions about events,
observed (rather than documented) access, countermeasures, plans, risk and simulation.

CQ-04 follows `svc:dependsOn` transitively in the query. The ontology does not declare the property
transitive: a path is something computed, not something the tenant declared.
