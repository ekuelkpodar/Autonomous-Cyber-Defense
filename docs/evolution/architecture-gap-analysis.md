# Architecture gap analysis

The directive's nine layers against the repository on 2026-12-08, after the first semantic slice.
"Have" means tested on synthetic data. Nothing is validated on real tenant data.

| Layer | Have | Gap | Size |
|---|---|---|---|
| 1. Acquisition | inventory, events, SBOM (CycloneDX, SPDX); KEV, NVD, EPSS, OSV (operator files), ATT&CK, D3FEND subsets | full public imports; ATLAS, CWE, GitHub advisories, STIX; cloud and identity sources; regulatory sources | large; mostly needs the owner's go-ahead for real fetches |
| 2. Normalisation | schema validation, deduplication, quarantine, provenance, alias suggestions | confidence scoring beyond the matcher's; data-quality reports; OCSF-style parsers for named tools | medium |
| 3. Semantic | **six draft ontology modules, SHACL shapes, deterministic mapping, RDF export** (this work) | remaining modules; alignment to UCO, STIX, D3FEND, OSCAL; reasoning; version migration between ontology versions | large |
| 4. Knowledge | PostgreSQL, Neo4j projection with scoped reconciliation, full-text event search | time-aware edges; snapshots with identifiers; vector retrieval (evaluate pgvector first) | medium |
| 5. Analytics | matching, three rules, heuristic priority, control gaps | network science; anomaly baselines; dependency analysis beyond one what-if | large |
| 6. Simulation | one deterministic what-if | Monte Carlo, recorded runs, limits, digital-twin snapshots, comparison | large |
| 7. Agents | gateway, mock provider, redaction, one flow | retrieval with checked citations, abstention, role configurations, evaluation sets | large |
| 8. Governance | policy engine, plan workflow, separation of duties, emergency stop, signed export | policy versions catalogue in the console, decision comparison, approval expiry review | small to medium |
| 9. Verification and learning | labels, rule evaluation, replay, proposals | model registry, calibration, drift, champion and challenger | medium |

## Isolation: the options the directive asks to compare

Today: one PostgreSQL database with forced row-level security and one application role; one Neo4j
database where every query template binds the tenant. Both are tested. Neither protects against a
stolen credential or a defect in the one module that talks to Neo4j.

| Option | What it adds | Cost | Migration |
|---|---|---|---|
| Shared database, RLS (today) | protection against application bugs | lowest | none |
| Per-tenant database role, same database | a stolen tenant credential reads one tenant; RLS policies can key on the role | one role and secret per tenant; connection pool per tenant or `SET ROLE`; the worker needs a way to act for each tenant | moderate: grants, provisioning, pool changes |
| Database per tenant | storage-level separation; per-tenant backup, restore and deletion | migrations, monitoring and backups multiply by tenant; cross-tenant reference data must be copied or shared read-only | high |
| Neo4j database per tenant (multi-database) | the tenant is the database, not a property | needs Neo4j Enterprise; Community has one user database | licence decision, then moderate |
| Neo4j instance per tenant | strongest graph separation on Community | one container per tenant; projection worker routes by tenant | high operational cost |

Recommendation, not a decision: per-tenant database roles first (largest gain for the cost), and
decide on Neo4j only after choosing between Community and Enterprise. Until then the platform must
not be described as having production-grade isolation. This is an owner decision (see roadmap, D-3).

## Technologies the directive names, and where each stands

| Technology | Position |
|---|---|
| RDFLib, pySHACL | adopted in this work; pinned in `requirements.lock` |
| RDF store (triple store) | not introduced, as directed; RDF is computed on request |
| pgvector | not installed; evaluate when retrieval work starts (M6) |
| Qdrant, Redis, Temporal, OPA | not introduced; no measured need. OPA is excluded by owner decision |
| NetworkX, SciPy | to be added with the first network-science feature (M3), not before |
| SimPy, Mesa, PyMC, pgmpy, SALib, CVXPY | optional groups, each added with its first tested model (M4) |
| PyTorch Geometric | research backlog only |
| MCP, A2A | evaluate in M6 for read-only analytical tools; nothing built |

## External standards: what was and was not done

Nothing was fetched from the network for this work. The ontology refers to RDF, RDFS, OWL, SKOS,
PROV-O, Dublin Core and SHACL terms by IRI, which copies no content. UCO, CASE, STIX, ATT&CK, D3FEND,
ATLAS, OSCAL, CSF, SP 800-53, CWE, CPE and OCSF were **not** imported and **no alignment was
asserted**: doing that properly means reading each current specification and its licence, which is
listed as work to do (roadmap M1.2) and partly needs permission to fetch. The existing ATT&CK and
D3FEND tables remain bundled subsets with their own licence notes.

## Discrepancies between documentation and code

None that change behaviour. Wording updated in `docs/architecture.md` (RDF no longer deferred) and
`IMPLEMENTATION_STATUS.md` (pass counter, test counts).
