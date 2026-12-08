# Mapping guide

The mapping is `packages/semantic/mapping.py`, version `semantic-mapping-1.2`. It is data: two
tables (`ENTITIES`, `RELATIONS`) of fixed queries and column-to-property pairs. `GET
/api/v1/semantic/mappings` and the Ontology explorer show the same tables.

## Record kinds

| Record | Table | Class | Notes |
|---|---|---|---|
| asset | `assets` | `asset:Asset` | safety class and data label become concepts; tags become one triple each |
| component | `software_components` | `asset:SoftwareComponent` | components marked removed are left out, with their findings |
| service | `business_services` | `svc:BusinessService` | |
| vulnerability | `vulnerabilities` | `vuln:Vulnerability` | reference data; only records this tenant's findings refer to; CVSS, EPSS and known-exploited stay separate properties |
| finding | `vulnerability_findings` | `vuln:VulnerabilityFinding` | always `core:Inferred`; match basis and confidence from the matcher |
| evidence | `evidence` | `ev:Evidence` | custody trail and content are not exported |
| control | `controls` | `ctl:SecurityControl` | status added at export time from `packages/compliance/status.py` |

## Relationships

| Predicate | From, to | Source | Kind of claim |
|---|---|---|---|
| `asset:hosts` | asset, component | `software_components.asset_id` | imported claim |
| `svc:supports` | asset, service | `asset_services` | declared |
| `svc:dependsOn` | service, service | `service_dependencies` (with type, redundancy, confidence on the assertion) | declared |
| `ctl:appliesTo` | control, asset | `control_assets` | declared |
| `ctl:supports` | evidence, control | `control_evidence`, accepted, result pass | declared, review status accepted |
| `ctl:contradicts` | evidence, control | `control_evidence`, accepted, result fail | declared, review status accepted |

Pending and rejected evidence links are not exported, the same choice the graph projection makes.

## Rules for changing the mapping

- Queries are constants and run on the caller's tenant connection. Never add a caller-supplied
  filter, and never read a tenant table through the owner connection.
- A new relationship needs a kind of claim. If it is not telemetry about the thing itself, it is not
  `core:Observed`. Nothing may be `core:Verified` until a recorded verification procedure exists.
- A stored value with no concept is an error (`ValueError`), not a guess.
- Add the round-trip test for every new record kind and an invalid case for every new shape.
- Bump `MAPPING_VERSION` when a column moves to another property or an IRI pattern changes.

## Round trip

`record_from_graph` is the inverse of `entity_triples` for the mapped columns. The test
`test_every_mapped_record_round_trips_through_rdf` takes every row the mapping queries return for a
seeded tenant, turns it into RDF and back, and compares. Columns that are not mapped (for example
the full provenance document, evidence custody) are not in the export and are not recovered.

## Not mapped

Events, action plans, draft obligation-to-control mappings, countermeasures and control-to-countermeasure
links, risk assessments, simulation runs, agent runs, audit entries. Also left out on purpose: an alert's
reasons and evidence payload, an incident's summary, timeline and owner, and a resemblance whose
technique is missing from the loaded reference subset.
