# Namespace registry

| Prefix | Namespace | Kind | Owner |
|---|---|---|---|
| `core` | `urn:acip:ont:core#` | ontology module | this repository |
| `asset` | `urn:acip:ont:asset#` | ontology module | this repository |
| `vuln` | `urn:acip:ont:vulnerability#` | ontology module | this repository |
| `svc` | `urn:acip:ont:service#` | ontology module | this repository |
| `ev` | `urn:acip:ont:evidence#` | ontology module | this repository |
| `ctl` | `urn:acip:ont:control#` | ontology module | this repository |
| `idn` | `urn:acip:ont:identity#` | ontology module | this repository |
| `det` | `urn:acip:ont:detection#` | ontology module | this repository |
| `shp` | `urn:acip:ont:shapes#` | SHACL shapes | this repository |
| `rdf`, `rdfs`, `owl`, `xsd`, `skos`, `prov`, `sh` | W3C namespaces | referenced, not copied | W3C |
| `dcterms` | `http://purl.org/dc/terms/` | referenced, not copied | DCMI |

## Instance identifiers

| Pattern | Used for |
|---|---|
| `urn:acip:tenant:{tenant uuid}` | the tenant |
| `urn:acip:tenant:{tenant uuid}:{kind}:{record uuid}` | a tenant record; kind is asset, component, service, finding, evidence, control, obligation, identity, alert or incident |
| `urn:acip:tenant:{tenant uuid}:assertion:{32 hex}` | the assertion about one relationship; the hex is the start of the SHA-256 of subject, predicate and object |
| `urn:acip:ref:vulnerability:{published id, percent-encoded}` | a shared vulnerability record |
| `urn:acip:ref:technique:{published id, percent-encoded}` | a shared technique record from the loaded reference subset |

Only UUIDs and percent-encoded published identifiers are placed in an IRI. Names never are.

## The base is a placeholder

`urn:acip:` is not a registered URN namespace and resolves nowhere. It was chosen because it claims
no internet domain the project may not control. Before anything outside this platform relies on
these identifiers, the owner should choose a base IRI under a domain Applied Insight controls (or a
persistent-identifier service) and the files should move to it as a major version (decision D-5).
Until then, treat every identifier here as internal.
