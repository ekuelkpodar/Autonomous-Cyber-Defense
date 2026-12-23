# Ontology architecture

Status: **draft**; modules are at version 1.0.0 except the control module, at 1.1.0 since obligations were added. Eight modules: core, asset, vulnerability, business service, evidence, identity, detection, security control. Written for this platform and tested on synthetic tenants. Not
reviewed by an ontologist, not used by any other system.

## Where RDF sits

```mermaid
flowchart LR
  PG[(PostgreSQL: system of record)] -->|fixed queries under row-level security| MAP[packages/semantic/mapping.py]
  ONT[ontologies/*.ttl] --> REG[registry]
  SHP[ontologies/shapes/*.ttl] --> VAL[SHACL validation]
  MAP --> G[RDF graph, in memory, per request]
  G --> VAL --> REP[report: conforms, violations, or not validated]
  G --> SER[Turtle, JSON-LD, N-Triples]
  PG --> PROJ[graph projection] --> NEO[(Neo4j)]
```

RDF is a third view next to PostgreSQL and Neo4j. It is computed when asked for and stored nowhere.
There is no triple store and no SPARQL endpoint. The only SPARQL that runs is in files shipped with
the platform (competency questions and two shape constraints).

## Modules

| Module | Namespace | Classes | Imports |
|---|---|---|---|
| core | `urn:acip:ont:core#` | Entity, TenantEntity, ReferenceEntity, Tenant, QualifiedStatement, Assertion, AssertionKind, DataLabel | none |
| asset | `urn:acip:ont:asset#` | Asset, SoftwareComponent, SafetyClass | core |
| vulnerability | `urn:acip:ont:vulnerability#` | Vulnerability, VulnerabilityFinding, FindingStatus | core, asset |
| service | `urn:acip:ont:service#` | BusinessService | core, asset |
| evidence | `urn:acip:ont:evidence#` | Evidence | core |
| control | `urn:acip:ont:control#` | SecurityControl, EvidenceStatus | core, asset, evidence |

```mermaid
flowchart TD
  A[asset:Asset] -->|asset:hosts, imported claim| C[asset:SoftwareComponent]
  A -->|svc:supports, declared| S[svc:BusinessService]
  S -->|svc:dependsOn, declared| S
  F[vuln:VulnerabilityFinding, inferred] -->|vuln:onAsset| A
  F -->|vuln:affectsComponent| C
  F -->|vuln:referencesVulnerability| V[vuln:Vulnerability, reference data]
  K[ctl:SecurityControl] -->|ctl:appliesTo, declared| A
  E[ev:Evidence] -->|ctl:supports or ctl:contradicts, declared and reviewed| K
```

## Design rules

1. **Kinds of claim stay apart.** Every exported relationship has one `core:Assertion` (RDF
   reification vocabulary) with exactly one `core:assertionKind` out of eight: observed, imported
   claim, declared, inferred, hypothesis, simulated, verified, disputed. The kind is fixed per
   relationship in the mapping. Today only three occur: imported claim, declared, inferred. Nothing
   the platform holds is "observed" or "verified" about these relationships, and the shapes reject an
   export that says otherwise.
2. **A finding is a statement, not a fact.** `vuln:VulnerabilityFinding` is a qualified statement of
   kind inferred, whatever its status.
3. **Absence stays absence.** A missing value produces no triple. "Internet exposed" absent means
   unknown; criticality absent means not rated.
4. **Derived values are marked as derived.** A control's evidence status is computed when the export
   is made (`ctl:statusAtExport`, with the rules version) and is in no table.
5. **Tenant in the identifier.** A tenant record's IRI contains the tenant id; reference records
   (vulnerabilities) have their own prefix and no tenant.
6. **Reuse by reference.** RDF, RDFS, OWL, SKOS, PROV-O, Dublin Core and SHACL terms are used by IRI.
   No external ontology content is copied or imported.

## What is deliberately not here

- No reasoner. Validation runs without inference; subclass axioms document intent and are used for
  `sh:class` checks only.
- No alignment with UCO, CASE, STIX, D3FEND, ATT&CK, OSCAL or OCSF. None was read for this version;
  claiming equivalence without that would be guessing. See the roadmap, item M1.2.
- No licence statement on the ontology files; the owner has not chosen one (decision D-5).
- Twenty-two of the directive's 28 modules.

## Versioning and compatibility

Each module carries `owl:versionInfo` and `owl:versionIRI`. The mapping has its own version
(`semantic-mapping-1.5`; 1.1 added obligations, 1.2 identities, alerts, incidents and techniques, 1.3 the AI inventory, 1.4 AI components, document records, linked cloud resources and requested links, 1.5 a resource label without the account and the derived approval state), reported with every export. Rules for changes:

- Adding a class, property or optional shape constraint: minor version.
- Removing or renaming a term, changing a domain or range, tightening a shape so that previously
  conforming data fails: major version, with a note here saying how old exports map to new ones.
- Changing which column feeds which property, or the IRI patterns: new mapping version.

No migration has been needed yet; this section has no history.

## Limits measured

One run, 4 vCPU container, synthetic tenant with 10,000 assets: 479,771 triples; 16 s to build;
19 s to write Turtle (30 MB); 243 s and 1.2 GB peak memory to validate. The API therefore refuses
an export above 2,000 records of one kind and does not validate above 20,000 triples (it says "not
validated", never "conforms"). `scripts/rdf_export.py` has no limit.
