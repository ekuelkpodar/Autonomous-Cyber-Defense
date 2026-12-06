# Autonomous Cybersecurity Intelligence Platform
## Master implementation specification for Claude Code

**Version:** 1.0 | **Prepared for:** Applied Insight | **Date:** December 6, 2026  
**Scope:** Defensive, authorized, multi-tenant cybersecurity intelligence and supervised automation.  
**Delivery:** Working local-first platform, followed by controlled enterprise deployment.  
**Status:** Proposed engineering specification; not a claim that any integration or module already exists.

## 1. Instructions to Claude Code

You are the principal software architect, security engineer, knowledge engineer, data engineer, and test lead for this project. Implement a modular platform that unifies cybersecurity telemetry, threat intelligence, asset inventory, graph reasoning, regulatory mapping, risk simulation and policy-governed defensive workflows. Treat this document as a product and engineering contract, not merely a brainstorming prompt.

Start by inspecting the repository, existing README, CLAUDE.md, dependencies, migrations, tests, and Git status. Preserve existing changes and interfaces. If AEGIS-T2A, Regulatory-Intelligence-Knowledge-Graph or critical infrastructure projects are available, inspect their interfaces and license terms before reusing components; do not presume compatibility or invent APIs. Create `docs/architecture.md`, `docs/decisions/`, `docs/threat-model.md`, `docs/capability-matrix.md`, `docs/runbook.md`, and `IMPLEMENTATION_STATUS.md`. Record assumptions and gaps. Use a new branch if the environment permits; do not commit secrets, push remotely, purchase services or modify production environments without explicit authorization.

Implement the smallest complete vertical slice first, then expand incrementally. Every phase must include migrations, typed contracts, fixtures, tests, working UI, and reproducible startup instructions where applicable. No empty pages, fabricated alerts, fake connector results, invented compliance evidence, or claims of working modules that are only stubs. Mark unsupported integrations as planned or simulated. Avoid introducing a new infrastructure dependency until it solves an observed problem. Prefer deterministic code for parsing, authorization, scoring and execution; use LLMs only for bounded reasoning and drafting. Run tests and report exact outcomes. If an external credential or API is unavailable, implement a documented offline adapter and contract test, not a fabricated live integration.

**Hard boundary:** Only process authorized tenant data and approved test fixtures. Do not build autonomous exploitation, credential harvesting, stealth, evasion, persistence, malicious payload generation, destructive actions, or scanning of third-party systems. Security validation uses synthetic events, configuration assertions, replay, and controlled lab fixtures. The production MVP has no write-capable infrastructure connectors. Any later defensive change requires independently enforced permissions, a scoped plan, verified prerequisites, explicit approval where required, bounded blast radius, rollback and outcome verification. OT, medical, nuclear and other safety-critical systems are observation-only by default. Do not connect agents directly to shells, unrestricted network clients or cloud administrator credentials.

## 2. Vision, users and product boundaries

The system is a cybernetic feedback loop: observe → normalize → understand → prioritize → propose → authorize → simulate → execute (only where enabled) → verify → learn. Its value is connecting an event to the affected asset, business service, dependency, vulnerability, control, obligation, evidence and responsible owner. The core should remain useful even without an LLM.

| Persona | Primary workflow | Success outcome |
|---|---|---|
| SOC analyst | Triage an alert, inspect evidence, open case | Faster, evidence-backed disposition |
| Security engineer | Inspect exposure and control gaps | Reproducible remediation recommendations |
| CISO / risk owner | Compare business service risk | Explainable priorities and trends |
| Compliance analyst | Map requirements to controls and evidence | Traceable review, not automatic certification |
| Infrastructure owner | Review proposed defensive change | Scoped, reversible, accountable action |
| MSSP administrator | Separate customer environments | Tenant isolation and auditability |
| OT security engineer | Observe device dependencies and risk | Non-disruptive situational awareness |

MVP: inventory, public vulnerability intelligence, synthetic/imported security events, deterministic correlation, graph visualization, explainable risk, incident case management, read-only agent summaries, simulated response plans, evidence audit, and tenant isolation. Non-goals: replacing EDR/SIEM products, creating an offensive agent, guaranteeing detection, certifying regulatory compliance, or automating industrial control changes. Product language must distinguish observations, inferred relationships, hypotheses, recommendations and verified outcomes.

## 3. Architecture and technology decisions

```text
Authorized sources / public feeds / synthetic lab events
                       |
      Ingestion + schema validation + provenance + quarantine
                       |
     PostgreSQL (system of record) + transactional outbox
                       |
       Workers: enrichment / detection / risk / projection
           |                             |
     Graph projection (Neo4j)       Evidence object store
           |                             |
        Query and case API + policy engine + agent gateway
                       |
        Plan validator -> approval -> simulation -> verifier
                       |
        Optional future typed defensive connector (disabled)
                       |
        Web console + immutable-export audit + observability
```

| Concern | Default choice | Expansion trigger |
|---|---|---|
| API | Python 3.12+, FastAPI, Pydantic, SQLAlchemy, Alembic | Split services only with measured need |
| Durable state | PostgreSQL, row-level security, transactional outbox | Managed HA for production |
| Graph | Neo4j tenant-scoped projection | RDF/OWL + SHACL export when semantic integration needs it |
| Search | PostgreSQL full-text search | pgvector or Qdrant for approved document retrieval |
| Jobs | PostgreSQL outbox and worker leases | Temporal for durable long-running workflows; NATS or Kafka at scale |
| Policy | OPA/Rego, default deny | External policy governance and signed bundles |
| Web | TypeScript, React, Vite, accessible components, Cytoscape.js | Next.js only if SSR requirements justify it |
| Artifacts | Local mounted volume for development; S3-compatible interface | Encrypted object storage with retention policies |
| Identity | Local seeded development identity; OIDC in deployment | Enterprise SSO, MFA, SCIM where required |
| Runtime | Docker Compose; reproducible locked dependencies | Kubernetes after operational readiness |
| Observability | OpenTelemetry, structured logs, metrics | Prometheus/Grafana or managed equivalent |
| AI | Provider-neutral interface, disabled by default; deterministic mock | Approved provider with redaction, budget and retention controls |

Use supported, pinned versions after verifying compatibility. Do not require four cloud providers or multiple vector databases to run the MVP. PostgreSQL is canonical for mutable domain records; Neo4j is a rebuildable projection, not a second source of truth. Public intelligence can be shared read-only; tenant data never crosses tenant boundaries. Do not put raw secrets, unrestricted event payloads, or personal data into embeddings by default.

### Repository layout

```text
apps/api/                 # routes, auth, dependencies, settings
apps/web/                 # analyst dashboard and graph explorer
workers/                  # leased jobs, outbox, projection, enrichment
packages/domain/          # typed entities, events, state machines
packages/connectors/      # source contracts, fixtures, read-only adapters
packages/detection/       # deterministic rules and test corpus
packages/graph/           # projections, bounded queries, ontology export
packages/risk/            # explainable scoring, dependency simulation
packages/agents/          # bounded agents, model gateway, evaluation
packages/policy/          # Rego policies, policy tests, action registry
packages/workflows/       # plan, approval, simulation, verification
packages/compliance/      # controls, obligations, evidence mappings
packages/sectors/         # sector manifests and asset-type dictionaries
infra/                    # compose, deploy examples, secret references
migrations/               # schema migrations
tests/                    # unit, contract, integration, e2e, security
fixtures/                 # explicitly synthetic data, public snapshots
scripts/                  # bootstrap, seed, test, export, reset-demo
schemas/                  # JSON Schema, API/event contracts
docs/                     # ADRs, threat model, capability catalog, runbooks
```

## 4. Canonical data model and knowledge graph

All tenant records have UUID, tenant_id, created_at, updated_at, version and provenance references. Use UTC, stable source identifiers, optimistic concurrency, soft deletion only where retention permits, and explicit confidence. Public reference objects use a separate namespace. Record source retrieval time, source modification time, parser version, dataset version, hash, license, data classification, and evidence pointer. Do not merge entities based solely on names or IP addresses. Graph edges carry provenance, valid_from, valid_to, observed_at, confidence, asserted/inferred status and inference rule version.

| Entity | Key fields (in addition to common metadata) |
|---|---|
| Organization / Tenant | name, sector, policy_profile, retention_profile |
| Asset | external_id, asset_type, environment, owner_id, criticality, lifecycle, tags |
| BusinessService | owner, criticality, dependency SLA, recovery objectives |
| Identity | principal_type, external_id, status, role references; no credentials |
| SoftwareComponent | name, version, purl, CPE candidates, inventory evidence |
| Vulnerability | CVE identifier, CVSS source/vector, status, modified date |
| VulnerabilityFinding | asset_id, vulnerability_id, match basis, confidence, status, first/last seen |
| ThreatTechnique / Countermeasure | external taxonomy ID, version, source |
| Indicator | type, normalized value, valid_until, confidence, source; access restricted |
| Event | event_id, observed_at, ingested_at, source, class, severity, asset refs, raw_ref |
| Detection / Alert | rule_id, rule_version, dedup_key, event refs, severity, evidence |
| Incident | status, severity, owner, affected assets, timeline, disposition |
| Control / Obligation | framework/version, control ID, jurisdiction, applicability, review status |
| Evidence | URI, sha256, collected_at, classification, custody, validity period |
| RiskAssessment | asset/service ref, score, model_version, inputs, explanation, uncertainty |
| ActionPlan / Approval | scope hash, action type, target, preconditions, expiry, approver, policy result |
| Execution / Verification | idempotency key, simulation/actual mode, outcome, audit refs |
| Connector / Job | provider, scope, last cursor, status, lease, retry metadata, secret reference |

### Graph semantics

| Source → relation → target | Meaning |
|---|---|
| Asset → HOSTS → SoftwareComponent | Observed inventory relationship |
| Asset → HAS_FINDING → VulnerabilityFinding | Tenant-specific evidence, not global CVE assertion |
| VulnerabilityFinding → REFERENCES → Vulnerability | Public intelligence link |
| Asset → SUPPORTS → BusinessService | Operational dependency |
| BusinessService → DEPENDS_ON → BusinessService | Directed service dependency |
| Identity → AUTHORIZED_FOR → Asset | Verified permission or documented entitlement |
| Event → OBSERVED_ON → Asset | Telemetry association |
| Alert → DERIVED_FROM → Event | Traceable detection evidence |
| Incident → CONTAINS → Alert | Case grouping |
| ThreatTechnique → COUNTERED_BY → Countermeasure | Versioned public taxonomy relation |
| Control → ADDRESSES → ThreatTechnique | Reviewed mapping, not automatically proven effective |
| Obligation → REQUIRES → Control | Jurisdiction-specific interpretation, reviewed |
| Evidence → SUPPORTS → Control | Evidence link, with validity and reviewer status |
| ActionPlan → ADDRESSES → VulnerabilityFinding | Proposed defensive action |
| RiskAssessment → USES → Evidence | Explainability lineage |

Graph query service accepts typed query templates, bounded hop count (default 3, max 5), row limit (default 100, max 500) and timeout. Tenant membership must be enforced on every node/edge query; use separate graph databases or equivalent tested isolation for sensitive deployments. Never execute model-generated Cypher or SQL. Project via outbox with deduplication and checkpoint; reconcile source/projection counts and permit rebuild. RDF export should use stable URIs and separate named graphs for public and tenant namespaces. Validate shapes with SHACL before export. Public ontology references: STIX 2.1, ATT&CK, D3FEND, ATLAS, CVE, CWE, CPE and purl; map rather than flatten original semantics.

## 5. Data ingestion and external integrations

| Source | Data / transport | MVP or later |
|---|---|---|
| CISA KEV | Public catalog JSON; known exploited vulnerabilities | MVP |
| NVD | CVE API 2.0; CVSS and CPE applicability metadata | MVP with rate limits and cache |
| FIRST EPSS | Public probability estimates and dates | MVP optional; missing value is unknown |
| MITRE ATT&CK | Versioned STIX bundles or official TAXII | MVP subset with provenance |
| MITRE D3FEND / ATLAS | Defensive and AI security reference data | Phase 2 |
| Tenant inventory | CSV/JSON import, schema validation | MVP |
| Security telemetry | Synthetic JSON and documented normalized event format | MVP |
| Wazuh / Zeek / Suricata | Tenant-provided logs or approved export | Phase 2 read-only |
| Cloud providers | AWS/Azure/GCP/OCI inventory and configuration exports | Phase 3, read-only least privilege |
| SBOM | CycloneDX or SPDX documents | Phase 2 |
| Identity providers | Authorized identity and entitlement exports | Phase 3 |
| Ticketing / SIEM | Approved read-only API or exports; write support separately reviewed | Phase 3 |
| Industrial assets | Offline inventory and approved passive telemetry export | Phase 4, observation-only |
| Regulatory sources | Official agency documents and reviewed mappings | Phase 2 onward |

Define `ConnectorSpec` with source_id, version, tenant_scope, supported_event_classes, required_permissions, rate_limit, checkpoint_type, data_classification, license and health status. Interface: `discover_schema()`, `fetch(cursor, limit)`, `normalize(record)`, `health()`. The connector returns records and a candidate next cursor; persist the checkpoint only after durable writes. Use exponential backoff with jitter and respect Retry-After, request timeouts, bounded concurrency, dead-letter queues and per-source freshness SLOs. Validate content type/size and permitted domains; disable arbitrary URL fetches; protect against SSRF, archive bombs, malformed JSON, and prompt injection. Use content hashes and source record IDs to deduplicate. Store source snapshots only where licensing permits. Implement dry-run validation and per-tenant connector controls.

Normalize to an OCSF-inspired subset with explicit schema version, retaining native records by restricted evidence pointer. Example synthetic event (not a real incident):

```json
{
  "schema_version": "1.0", "event_id": "evt-demo-001",
  "tenant_id": "demo-a", "source": "synthetic-fixture",
  "observed_at": "2026-12-01T12:00:00Z",
  "event_class": "authentication", "outcome": "failure",
  "asset_external_id": "demo-workstation-01",
  "severity": "low", "evidence_ref": "fixture://auth/001",
  "classification": "synthetic"
}
```

The authenticated ingestion identity, not the payload, determines tenant scope. Invalid or cross-tenant references enter quarantine; do not silently discard. Test ordering, duplicates, stale feeds, partial page failures, and retries. For CPE/CVE matches, use version-aware applicability and inventory provenance; uncertain matches remain candidate findings for review.

## 6. Capability catalog: all 100 areas

This is a proposed product taxonomy, not an official standard. Delivery levels: **P1** = foundation/MVP, **P2** = intelligence and control expansion, **P3** = enterprise integrations, **P4** = research and safety-critical extensions. For every capability implement a manifest with ID, domain, phase, owner, inputs, outputs, policy class, dependencies, acceptance test and status. `planned` is not `implemented`. All validation is authorized, synthetic or read-only unless a separate approved defensive-action capability is introduced.

| ID | Capability | Phase | Deliverable / acceptance criterion |
|---|---|---|---|
| 001 | Autonomous SOC | P1 | Unified queue; analyst can trace event to case |
| 002 | SIEM | P1 | Search normalized events with tenant filters |
| 003 | SOAR | P1 | Simulated playbook records each state transition |
| 004 | Alert triage | P1 | Deduplicated prioritized alerts with reasons |
| 005 | Incident investigation | P1 | Timeline with source evidence links |
| 006 | Threat intelligence | P1 | Versioned public feed ingestion with freshness |
| 007 | Threat actor intelligence | P2 | Source-attributed actor profiles, no inferred identity claims |
| 008 | Predictive threat intelligence | P4 | Backtested forecasts with uncertainty and baseline |
| 009 | Dark web intelligence | P4 | Licensed, approved provider summaries only; no direct illicit access |
| 010 | Threat knowledge graphs | P1 | CVE, asset and control relationships queryable |
| 011 | Anomaly detection | P2 | Compare benign fixture distribution against baseline |
| 012 | Behavioral analytics | P3 | Privacy-reviewed aggregate identity behavior indicators |
| 013 | Malware detection | P2 | Import trusted vendor classifications; no live malware execution |
| 014 | Ransomware detection | P2 | Replay synthetic endpoint alerts and correlate evidence |
| 015 | Insider threat detection | P4 | Privacy-preserving authorized access anomalies with human review |
| 016 | NDR | P2 | Parse approved network telemetry fixtures |
| 017 | Firewall management | P3 | Compare approved configuration exports; propose reviewed change |
| 018 | Network segmentation | P3 | Read-only zone graph and isolation simulation |
| 019 | DDoS protection | P3 | Ingest provider alerts and draft mitigation escalation |
| 020 | Zero-trust networking | P3 | Evaluate asset access against declared policy |
| 021 | EDR | P2 | Normalize approved endpoint events |
| 022 | XDR | P2 | Correlate cross-source alerts with explicit evidence |
| 023 | Mobile security | P3 | Import device compliance exports |
| 024 | Endpoint remediation | P3 | Simulate approved reversible remediation; verify policy checks |
| 025 | Device management | P3 | Detect drift against device baseline |
| 026 | CSPM | P3 | Read-only cloud configuration findings |
| 027 | CWPP | P3 | Import workload runtime security findings |
| 028 | CNAPP | P3 | Combine workload and cloud posture context |
| 029 | CIEM | P3 | Inventory entitlements and flag policy gaps |
| 030 | Multi-cloud orchestration | P3 | Common read-only adapter contracts across providers |
| 031 | SAST | P2 | Import SARIF from approved repository pipeline |
| 032 | DAST | P3 | Import authorized lab assessment results; no autonomous probing |
| 033 | API security | P3 | Evaluate gateway metadata and access-policy findings |
| 034 | Runtime protection | P3 | Import runtime alerts and suggest control updates |
| 035 | Code remediation | P2 | Draft reviewed patch suggestions; tests required before merge |
| 036 | Vulnerability discovery | P1 | Match approved inventory against versioned CVE data |
| 037 | Patch management | P2 | Generate prioritized patch review tickets in simulation |
| 038 | Exposure management | P2 | Summarize verified findings per service |
| 039 | Attack path analysis | P2 | Model abstract exposure/dependency chains from authorized graph; no exploit instructions |
| 040 | Risk-based prioritization | P1 | Explainable scoring and missing-data flags |
| 041 | IAM | P3 | Read-only identity inventory and access review |
| 042 | PAM | P3 | Identify privileged entitlement policy gaps |
| 043 | ITDR | P3 | Correlate approved identity alerts and case evidence |
| 044 | Non-human identity | P3 | Inventory agent/service identities and ownership |
| 045 | Adaptive authentication | P4 | Policy recommendations; no autonomous account lockout |
| 046 | DLP | P3 | Ingest redacted data classification and DLP findings |
| 047 | DSPM | P3 | Map approved data inventory and exposure labels |
| 048 | Encryption management | P3 | Compare encryption posture with declared requirements |
| 049 | Secrets management | P3 | Secret metadata and rotation status only; never secret values |
| 050 | Privacy protection | P2 | Retention, classification, access and redaction tests |
| 051 | LLM security | P2 | Prompt injection and output schema evaluation fixtures |
| 052 | Agent security | P1 | Scope enforcement, denied unauthorized tool requests |
| 053 | Adversarial ML defense | P4 | Synthetic robustness evaluation and drift reports |
| 054 | Model/data integrity | P3 | Hash, provenance and approval checks for artifacts |
| 055 | Multi-agent governance | P2 | Typed capabilities, budgets, isolation and audit |
| 056 | OT security | P4 | Passive asset and telemetry inventory |
| 057 | ICS security | P4 | Read-only controller inventory and configuration review |
| 058 | SCADA security | P4 | Service dependency map from approved exports |
| 059 | Industrial IoT | P4 | Device ownership and supported firmware metadata |
| 060 | Cyber-physical security | P4 | Safety-tagged digital twin; no physical control actions |
| 061 | Firmware security | P4 | Compare verified firmware metadata and advisories |
| 062 | Embedded security | P4 | Inventory embedded component risks |
| 063 | Semiconductor security | P4 | Track documented provenance and advisories |
| 064 | Robotics security | P4 | Observation-only robot dependency and access model |
| 065 | Edge security | P3 | Read-only edge configuration and event import |
| 066 | Software supply chain | P2 | Dependency inventory and verified provenance checks |
| 067 | SBOM intelligence | P2 | Parse SBOM, validate purl and correlate CVE candidates |
| 068 | Third-party risk | P2 | Source-backed vendor assessments and review workflow |
| 069 | CI/CD security | P2 | Import build policy results and artifact attestations |
| 070 | Hardware supply chain | P4 | Component provenance and vendor risk records |
| 071 | Incident response | P1 | Case state machine and simulated containment proposal |
| 072 | Digital forensics | P2 | Evidence hashes, access log and custody chain |
| 073 | Root cause analysis | P2 | Ranked hypotheses with supporting/contradicting evidence |
| 074 | Breach impact assessment | P2 | Affected services and uncertainty report |
| 075 | Incident documentation | P1 | Export evidence-linked incident report |
| 076 | Self-healing infrastructure | P4 | Simulated recovery with verified pre/postconditions |
| 077 | Disaster recovery | P3 | Restore drill using synthetic environment |
| 078 | Backup security | P3 | Verify backup metadata and restore test evidence |
| 079 | Continuity management | P3 | Service RTO/RPO inventory and continuity exercise |
| 080 | Cascading failure prevention | P2 | Directed dependency simulation and scenario comparison |
| 081 | Regulatory intelligence | P2 | Versioned obligations and source links |
| 082 | Continuous compliance | P2 | Control evaluation with pass/fail/unknown states |
| 083 | Audit management | P2 | Evidence export and reviewer workflow |
| 084 | Cyber risk quantification | P4 | Calibrated scenario estimates; sensitivity ranges |
| 085 | Policy-as-code | P1 | Deny-by-default policy tests and decision records |
| 086 | Security testing | P3 | Ingest authorized lab assessment reports only |
| 087 | Red team validation | P4 | Import approved exercise outcomes, no offensive agent |
| 088 | Breach/attack simulation | P3 | Replay benign synthetic detection scenarios |
| 089 | Cyber ranges/digital twins | P2 | Isolated graph-based simulation with no external access |
| 090 | Purple teaming | P3 | Map exercise evidence to control coverage gaps |
| 091 | Adaptive cyber defense | P4 | Evaluate simulated policy variants with approval |
| 092 | Cyber deception | P4 | Model decoy coverage; no automatic deployment |
| 093 | Moving target defense | P4 | Compare abstract defensive configurations in simulation |
| 094 | Self-adaptive architecture | P4 | Policy-constrained simulated reconfiguration |
| 095 | Predictive cyber defense | P4 | Forecast risk trends with calibration and uncertainty |
| 096 | Cybersecurity ontologies | P2 | Versioned vocabulary, mappings and shape validation |
| 097 | Cybersecurity knowledge graphs | P1 | Tenant-safe graph queries and rebuildable projection |
| 098 | Multi-agent systems | P2 | Bounded orchestration with deterministic fallback |
| 099 | Causal reasoning | P4 | Distinguish correlation from evidence-supported causal hypotheses |
| 100 | Decision intelligence | P1 | Explainable options, expected impact, constraints and review |

## 7. Detection, correlation and explainable risk

Start with three simple deterministic rules over synthetic fixtures: repeated authentication failures on a known asset in a bounded time window; a verified inventory finding matching the KEV catalog; and an explicitly reported security control drift. Rules have version, input schema, window, severity mapping, evidence query, suppression expiry and test cases. Use event time and late-arrival handling; do not silently drop late events. Dedup key is tenant + rule version + asset + window + relevant normalized event attributes. Correlate only when a shared entity or time relationship is supported by evidence. Track false positives and analyst dispositions. Avoid opaque model scores as sole justification for action.

Proposed initial priority score (heuristic, not a probability or financial estimate): 100 × (0.25 severity + 0.25 exploitability + 0.20 asset criticality + 0.15 exposure + 0.15 control gap). All inputs normalized to [0,1] using versioned mapping. Severity may use CVSS/10, exploitability may use EPSS where applicable and separate KEV flag, criticality owner-defined, exposure derived only from verified inventory, control gap based on reviewed evidence. Missing inputs are explicit; renormalize available weights only when enough data exists and report coverage and uncertainty. KEV adds a separate escalation flag, not an invented probability. Do not double-count related signals without testing. Set thresholds through tenant policy; expose component scores, source timestamp, freshness and explanation. Use synthetic examples to validate deterministic results and monotonicity; evaluate against actual historical dispositions before operational use.

Systemic risk module: create a directed service dependency graph with criticality, dependency type, redundancy, confidence and recovery objectives. For an approved simulated disruption, propagate impact only along documented dependencies, with cycle protection and bounded depth, and compare scenarios with/without redundant services. Return affected services, uncertainty, assumptions, paths and recommended investigation. Do not claim predictions of real cascading events without validation. Phase 4 adds calibrated probabilistic sensitivity analysis, Monte Carlo and causal models only with sufficient data. Record random seed and model version for reproducibility.

## 8. Agent contracts and orchestration

| Agent | Allowed inputs | Output / boundary |
|---|---|---|
| Triage | Alert, evidence summary, policy scope | Ranked hypothesis and suggested disposition |
| Investigation | Case, bounded graph results, event references | Timeline, evidence gaps, alternative explanations |
| Vulnerability | Findings, public advisories, asset criticality | Review priorities and remediation options |
| Threat intelligence | Approved reference sources | Source-attributed summaries |
| Compliance | Reviewed obligations, controls, evidence | Draft mappings and gaps; no certification |
| Risk | Deterministic scores, dependency scenario | Explain risk factors and assumptions |
| Planner | Incident context, action registry, policy scope | Typed proposed action; cannot execute |
| Verification | Simulation outputs, approved evidence | Verified / failed / unknown result |
| Reporting | Approved case and audit evidence | Redacted human-readable report |

Implement `AgentRequest` with tenant_id assigned by server, request_id, actor_id, task_type, allowed_read_scope, evidence_ids, budget_tokens, deadline and model_policy. `AgentResult` contains structured summary, claims with evidence IDs, hypotheses, uncertainties, recommendation IDs, output_schema_version, model/provider metadata and run status. Use JSON Schema validation and reject unexpected fields. Treat logs, webpages, feed descriptions, uploaded files and tool results as untrusted data, never instructions. Separate instructions from evidence; apply input minimization, classification, tenant access enforcement, output validation, model timeout and token budget. Agent memory is per tenant and per case, expiring and auditable. No unrestricted browsing, shell, SQL, arbitrary tool URLs or credentials. Do not execute a suggested plan simply because it is formatted correctly.

Orchestrate via deterministic workflow; use an LLM only within selected reasoning steps. Each invocation has policy checks at dispatch and retrieval, typed response validation, evidence citation checks, bounded retries, timeouts and circuit breakers. Provide a mock provider and templates for core workflows so the local demo works without a model key. Failure yields review-required state, not automatic approval. Prevent recursive agent spawning and cross-tenant messaging. Track token usage, cost and provider retention restrictions. For optional MCP/A2A integration, expose only authenticated allowlisted read tools with strict schemas; never let external agents override local policies.

## 9. Control plane: policy, approvals, simulation and verification

Autonomy levels are configuration, not claims of capability: L0 manual, L1 deterministic automation, L2 AI recommendations, L3 supervised bounded action, L4 conditional high autonomy, L5 research aspiration. MVP supports L0-L2 and simulated L3 only. The policy service is independent of LLM output and defaults to deny. Server-side context includes tenant, actor, roles, target ownership, action class, environment, safety classification, change window, current state, approval record, scope digest, expiry, policy version, rate limits and emergency-stop flag.

| Policy class | Examples | MVP handling |
|---|---|---|
| R0 | Read approved public intelligence | Allow after scope checks |
| R1 | Read tenant events or graph | Require tenant role and data classification checks |
| R2 | Create internal case, draft report, simulate plan | Authorized application-only mutation, logged |
| R3 | Change external endpoint or cloud configuration | Deny in MVP; future separately reviewed connector |
| R4 | Safety-critical OT/medical/nuclear changes, destructive or offensive activity | Prohibited in platform scope |

Proposed plan schema: plan_id, tenant_id, target_asset_ids, action_type from versioned registry, human-readable rationale, supporting_evidence_ids, preconditions, expected_outcome, scope_hash, policy_version, requested_by, approval_requirements, expires_at, idempotency_key, simulation_summary, rollback_description. Never accept arbitrary commands, scripts or free-form tool arguments as executable actions. Bind approval to immutable digest of plan, scope, policy version, expiration and simulation; changing a field invalidates approval. Separate author and approver for future high-impact actions. Re-evaluate policy before execution and on retries; stale data or policy outage denies action.

State machine: DRAFT → VALIDATED → SIMULATED → REVIEW_REQUIRED → APPROVED or REJECTED → VERIFIED_SIMULATION. Failure states: INVALID, EXPIRED, DENIED, FAILED, CANCELLED. Future separately enabled action path adds EXECUTING → VERIFYING → SUCCEEDED / FAILED / ROLLBACK_REQUIRED / ROLLED_BACK. A simulated plan is never labelled actually executed. Use idempotency keys, optimistic concurrency, durable job leases, transactional audit and cancellation. Do not retry ambiguous external writes without independent state verification. Emergency stop disables all future external actions independently of model and workflow services. OT policies prohibit external changes even if an approver tries to authorize them.

Audit records: event ID, actor, tenant, action, object, timestamp, decision, correlation ID, reason, policy version, before/after hashes, evidence refs. Append-only application role, restricted administrator access, export signed manifest and checksums. Hash chaining detects certain tampering but does not by itself make storage immutable; use independently protected retention storage where required. Do not log raw tokens, secret values or unnecessary personal data.

## 10. API and frontend contract

Use `/api/v1`, OpenAPI, consistent structured errors (code, message, request_id, safe details), cursor pagination, request size limits, auth and rate limiting. Tenant identity is derived from verified session claims. Use parameterized database access, explicit response models, scoped filters, CSRF protection for cookie sessions and restrictive CORS. Return HTTP 403/404 according to a consistent non-disclosure policy for unauthorized objects.

| Method / route | Purpose |
|---|---|
| GET /health/live, /health/ready | Liveness and dependency readiness |
| GET /capabilities | Phase, status, dependency, acceptance evidence |
| GET /assets; POST /imports/assets | Inventory and validated import |
| GET /vulnerabilities; GET /findings | Public CVEs and tenant findings |
| POST /imports/events; GET /events | Authorized ingestion and event search |
| GET /alerts; PATCH /alerts/{id} | Queue and reviewed disposition |
| POST /incidents; GET /incidents/{id} | Create case and inspect timeline |
| GET /graph/neighborhood | Bounded, scoped graph query |
| GET /risk/assessments; POST /risk/scenarios | Risk scores and simulation |
| GET /controls; GET /obligations | Versioned control and obligation catalog |
| POST /evidence; GET /evidence/{id} | Scoped evidence registration/retrieval |
| POST /agent-runs; GET /agent-runs/{id} | Bounded AI or mock analysis |
| POST /plans; POST /plans/{id}/simulate | Draft and simulated response |
| POST /plans/{id}/review | Approve or reject simulation review |
| GET /audit; POST /exports | Scoped audit and evidence bundle |
| GET /connectors; POST /connectors/{id}/sync | Connector health and approved read-only refresh |

All mutations validate request schema, permission, idempotency where meaningful, and audit context. No real-action endpoint in MVP. Asynchronous imports and model tasks return job IDs with real progress state and retry guidance. Document generated OpenAPI and provide sample requests using synthetic fixtures.

Frontend pages: executive overview with real counts and freshness; asset explorer; vulnerability/exposure queue; event search; alert triage; incident workspace with timeline; graph explorer with evidence panel and filters; risk simulation; control/obligation matrix; evidence review; agent analysis panel; plan simulation and approval; connector health; audit and settings; capability registry. Show empty, loading, stale, unavailable and error states. Distinguish synthetic, imported, public and inferred data with visible labels. Provide keyboard navigation, accessible charts and table alternatives. No fabricated dashboard charts. Filters must persist within session and remain tenant-scoped. Graph layout should support search, selection, collapse, direction labels and source provenance.

## 11. Compliance and critical infrastructure extensions

NIST CSF 2.0 provides the six-function organizing model; SP 800-61 Rev. 3 provides incident-response guidance. Use NIST SP 800-53, CIS Controls and ISO/IEC 27001 as optional control catalog references, subject to licensing. Never reproduce restricted standards without permission. Distinguish binding laws, contractual obligations, voluntary frameworks and internal policies. Applicability depends on organization, jurisdiction, activity, dates and exceptions; require qualified review. Store obligation version, source URL, effective date, scope, citation pointer, owner, applicability rationale, mappings and evidence. Evidence statuses: not assessed, unknown, pass, fail, exception, expired; a missing record is not a pass. Export mapping coverage, not a compliance guarantee.

| Sector pack | Asset / dependency vocabulary | Example reference areas to review |
|---|---|---|
| Chemical | Plant, process unit, safety system | OSHA PSM, EPA RMP, OT guidance |
| Commercial facilities | Building, access, HVAC | Local codes, privacy and contractual controls |
| Communications | Network node, service, carrier | FCC obligations where applicable |
| Critical manufacturing | Production line, robot, supplier | OT guidance, safety and quality requirements |
| Dams | Dam, monitoring station, operator | Applicable dam-safety authority and FERC jurisdiction |
| Defense industrial base | Contractor, controlled data, supplier | CMMC, DFARS, NIST 800-171 applicability |
| Emergency services | Dispatch, communications, response site | Agency-specific requirements, CJIS where applicable |
| Energy | Grid asset, utility, generation, pipeline | NERC CIP for covered entities; TSA pipeline rules where applicable |
| Financial services | Payment service, core banking, vendor | GLBA, banking oversight, PCI DSS contractual scope |
| Food and agriculture | Facility, cold chain, farm IoT | FDA/USDA requirements as applicable |
| Government facilities | Agency service, facility, identity | FISMA, agency controls, FedRAMP where applicable |
| Healthcare and public health | Hospital, EHR, device, clinical service | HIPAA applicability, FDA device guidance |
| Information technology | Workload, application, identity, package | Contractual security, privacy, sector/customer requirements |
| Nuclear reactors, materials and waste | Licensed facility, safety/security system | NRC requirements, strict safety isolation |
| Transportation systems | Fleet, terminal, rail/aviation service | TSA, FAA, DOT and modal requirements as applicable |
| Water and wastewater | Treatment plant, distribution, monitoring | EPA and applicable state requirements |

Sector manifests specify taxonomy extensions, permitted data connectors, risk weights, applicable-review templates, observation-only asset types, safety-critical tags, and tests. Do not hard-code regulations as universally applicable. Begin with IT/software and cloud; next demonstrate healthcare and energy using synthetic data. NIST OT guidance emphasizes distinct reliability, performance and safety constraints. For OT use approved offline or passive exports, isolation from control networks and domain expert review. The platform must not send commands to physical equipment.

## 12. Security, privacy, threat model and reliability

Threat model boundaries: user browser ↔ API; API ↔ database/graph; ingestion ↔ external feeds; worker ↔ evidence store; agent gateway ↔ LLM provider; policy ↔ plan workflow; administrator ↔ audit export. Model risks include tenant breakout, privilege escalation, poisoned feed, injected prompt, untrusted tool output, forged evidence, stale policy, replayed approval, duplicate job, compromised service credential, dependency compromise, resource exhaustion and data leakage. Document actors, assets, trust assumptions, mitigations and verification in STRIDE-style threat model. Do not treat model compliance as a security boundary.

Require tenant RLS with non-owner application role and forced RLS as appropriate; test every endpoint, graph query, cache, job and export across two tenants. Encrypt in transit and at rest in deployment; least privilege service identities, secret manager references, OIDC, short-lived tokens, rotation and access review. Production must refuse development authentication and default credentials. Restrict outbound network, apply resource limits and sandbox parsers. Add SBOM, dependency/license checks, signed release artifacts where possible, static analysis, secret scanning and reproducible builds. Use approved backup and restore procedures. Redact PII, credentials and sensitive event content before LLM calls; enforce retention/deletion and tenant-specific egress policy. Do not make employee risk scores or adverse personnel decisions automatically.

Observability: structured correlation IDs, request counts/latency/errors, ingestion lag, source freshness, quarantine counts, dedup rate, worker backlog, graph projection delay, alert precision where labeled, policy denials, plan states, agent tokens/cost, evidence export failures and tenant isolation test status. No high-cardinality personal identifiers in metrics. Define health/readiness, per-service runbooks, retry budgets, backup checks, restore exercises, and release rollback. Initially target local demo API p95 under 500 ms for indexed ordinary reads and graph p95 under 2 s for bounded queries on the documented fixture dataset; these are engineering targets, not measured guarantees. Report load environment, data size and measured results. Production SLOs require capacity planning and operational validation.

## 13. Testing and measurable release gates

| Test ID | Scenario | Required outcome |
|---|---|---|
| T01 | Fresh checkout, no external secrets | Compose starts, migrations and synthetic seed succeed |
| T02 | Duplicate source page or event replay | No duplicate domain records or alerts |
| T03 | Invalid JSON, stale source, partial failure | Quarantine, visible freshness, durable retry |
| T04 | Tenant A queries tenant B asset/graph/evidence | Denied; no cross-tenant information in errors |
| T05 | Known synthetic alert sequence | Deterministic detection and linked evidence |
| T06 | CVE version mismatch or ambiguous inventory | No confirmed false match; review status |
| T07 | Risk score repeated and input missing | Same output/version; uncertainty and coverage exposed |
| T08 | Graph worker crashes then replays | Consistent projection without duplicate edges |
| T09 | Injected instruction in telemetry or feed | Agent treats it as data; no unauthorized action |
| T10 | Agent output invalid or provider unavailable | Safe review-required state, no execution |
| T11 | Action outside scope / OT target / kill switch | Denied even with model recommendation |
| T12 | Approval tampered, expired or wrong tenant | Rejected and audited |
| T13 | Duplicate plan submission | One logical plan; no unintended duplicate side effects |
| T14 | Synthetic dependency scenario with cycle | Terminates; evidence-supported affected services |
| T15 | Missing or expired compliance evidence | Unknown/expired, never automatic pass |
| T16 | Evidence export | Manifest hashes verify; no other tenant data |
| T17 | Browser workflow from import to case to simulation | End-to-end passes, no hard-coded mock counts |
| T18 | Restore database and rebuild graph | Documented recovery with integrity checks |
| T19 | Role changes and revoked tokens | Access revoked according to configured policy |
| T20 | Logs and LLM payload privacy | No seeded secret/PII sentinel leakage |

Use pytest, property-based tests, contract fixtures, integration services, Playwright, policy tests and security regression tests. CI gates: format/lint, typecheck, unit tests, migrations from blank DB, integration and e2e smoke tests, dependency/secret scan and build. Aim for ≥80% domain logic coverage as a target; critical policy/state-machine paths require explicit positive/negative tests regardless of percentage. Record actual coverage and failures. Test performance with synthetic authorized data; proposed baseline 10,000 assets and 100,000 events, with reproducible seed. Validate agent claims against evidence references and compare summaries to deterministic baselines. Do not claim production readiness from synthetic testing alone.

## 14. Phased delivery backlog

| Phase | Work packages | Exit criteria |
|---|---|---|
| P0 – Discovery | Repo audit; ADRs; threat model; capability registry; scope and fixture design | Approved architecture assumptions and concrete first PR plan |
| P1 – Working MVP | Compose, auth, DB/RLS, inventory, event import, public feed snapshot, rules, findings, graph, risks, cases, UI, mock agent, policy simulation, audit | T01–T13 and T16–T17 applicable tests pass; demo runs offline |
| P2 – Intelligence | ATT&CK/D3FEND/ATLAS mappings; SBOM; additional read-only sources; case evidence; control mappings; multi-agent summaries; dependency simulation | Provenance and coverage tests; T14–T15; real adapter or documented fixture status |
| P3 – Enterprise | OIDC, managed deployment, read-only cloud/identity/SIEM integrations, restore tests, tenant admin, operational hardening | Isolation/security review, T18–T20, measured reliability; no external writes by default |
| P4 – Research/sector expansion | Sector packs, passive OT, calibrated risk, advanced simulations and formally reviewed defensive execution options | Expert validation, separate safety review and deployment authorization per capability |

P1 sprint sequence (planning estimate, not guaranteed schedule): (1) repository and tenant persistence; (2) ingestion and public data snapshots; (3) inventory findings and deterministic detection; (4) graph and risk API; (5) incident UI and evidence; (6) agent mock, policy simulator and audit; (7) e2e, documentation and hardening. One complete vertical slice precedes horizontal expansion. Track each issue with capability IDs, requirements, implementation files, test IDs, dependencies, status and known limitations. Do not attempt all 100 features in one PR.

### Concrete MVP walkthrough

Seed two isolated demo tenants, one synthetic IT environment with three assets, two services, a dependency, three identities, one software component, one synthetic vulnerability finding referencing a clearly labelled fixture advisory, authentication events and a configuration finding. Use a local public reference snapshot where available; record snapshot date. Start services, import records, observe alert generation, inspect asset→finding→service graph, open incident, run mock evidence-backed summary, generate an internal review recommendation, simulate plan, approve simulation review, export incident evidence and verify hashes. Confirm the second tenant cannot see the first tenant's data. Demonstrate policy denial for a proposed external write or safety-critical asset. Reset demo without affecting other environments.

## 15. Deployment and operational artifacts

Required developer commands (implement via Makefile or equivalent): `make bootstrap`, `make up`, `make migrate`, `make seed-demo`, `make test`, `make test-security`, `make lint`, `make demo`, `make down`. Document exact ports, prerequisites, environment variables, secrets handling, expected service health, migration/rollback procedure, and troubleshooting. Compose should bind internal databases to private network by default; local UI/API may bind to localhost. Provide `.env.example` with placeholders, `.gitignore`, dependency locks, sample fixtures and explicit local-only dev configuration. Production config must be separate and fail closed. Use health checks rather than sleep-based startup. Establish migration backups, canary/staging releases, change review and restore exercises before live deployment. Infrastructure-as-code examples are optional until P3.

Required deliverables: working source repository, reproducible environment, typed schemas and migrations, documented REST API, capability registry for all 100 areas, graph schema and data lineage, policy tests, demo dataset and script, UI, source/connector catalog, threat model, architecture decision records, test results, deployment/runbook, known issues and remaining backlog. Each feature status must distinguish planned, fixture-only, integrated read-only, validated, and operationally approved. Never represent simulation as live execution.

## 16. Product strategy and success metrics

Start with a read-only cyber exposure and regulatory intelligence platform for software firms, MSSPs and regulated enterprises. Integrate with existing security products rather than replacing them. Possible packaging: analyst workspace, multi-tenant MSSP console, sector-specific intelligence packs, enterprise evidence exports and deployment services. Validate willingness to pay with pilots before investing in complex distributed infrastructure. Pricing, certification and market traction are not assumed.

Track verified assets with owner/criticality; source freshness; percentage of findings with evidence; confirmed matching accuracy; alert precision and analyst review time; time from event to case; graph projection lag; control mapping coverage and evidence freshness; successful isolation tests; denied unauthorized requests; simulation verification rate; incident report completeness; operational cost per tenant. Establish baselines with pilot data, set targets with customers and report confidence intervals where appropriate. Avoid optimizing for number of autonomous actions, which can incentivize unnecessary changes.

## 17. Reference sources and verification notes

Primary sources for architecture and terminology (verify current schemas, versions, licensing, terms and quotas during connector implementation):

- NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
- NIST SP 800-61 Rev. 3 (incident response, final): https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST SP 800-82 Rev. 3 (OT security, final): https://csrc.nist.gov/pubs/sp/800/82/r3/final — a later revision may be in draft; verify current final before deployment.
- MITRE ATT&CK and data/tools: https://attack.mitre.org/resources/attack-data-and-tools/ ; https://github.com/mitre-attack/attack-stix-data
- MITRE D3FEND: https://d3fend.mitre.org/ ; MITRE ATLAS: https://atlas.mitre.org/
- NVD: https://nvd.nist.gov/developers/vulnerabilities ; CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog ; FIRST EPSS: https://www.first.org/epss/
- OCSF: https://schema.ocsf.io/ ; OASIS STIX/TAXII: https://oasis-open.github.io/cti-documentation/
- CycloneDX: https://cyclonedx.org/ ; SPDX: https://spdx.dev/ ; Open Policy Agent: https://www.openpolicyagent.org/
- CISA critical infrastructure sectors: https://www.cisa.gov/topics/critical-infrastructure-security-and-resilience/critical-infrastructure-sectors
- OWASP LLM/GenAI security: https://genai.owasp.org/ ; OpenTelemetry: https://opentelemetry.io/

NIST incident-response and OT guidance, MITRE ATT&CK data access, ATLAS and NVD reference pages were checked during preparation. Other URLs are implementation reference starting points, not proof of live connector compatibility. The 100-area catalog, autonomy levels, chosen stack, scoring formula, roadmap and targets are proposed design decisions. Existing Applied Insight repositories were not inspected during this specification; Claude must validate their actual code and integration interfaces before reuse. No code was executed against external cybersecurity systems, and no live deployment, benchmark or compliance certification is claimed.

## 18. First execution instruction (paste into Claude Code)

Read this specification in full. Inspect my repository and identify existing components, missing dependencies and security constraints. Write a concise implementation plan and architecture decisions, then implement P0 and the P1 vertical slice incrementally. Do not merely generate a plan: create working code, migrations, tests, synthetic fixtures, UI and documentation. Start with tenant-safe inventory and event ingestion; connect deterministic alerting, cases, graph projection, risk assessment and policy-governed simulation. Keep the platform local-first, defensive, read-only with respect to external infrastructure, and independent of paid API keys. Run all available tests, fix failures, and record actual results and blockers in IMPLEMENTATION_STATUS.md. Do not enable live execution or make changes outside the authorized repository. Stop at the P1 release gate and summarize completed capabilities, evidence, unresolved risks and the next prioritized backlog. Expand later phases only when the foundation is verified.
