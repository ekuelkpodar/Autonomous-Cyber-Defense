# Autonomous Cybersecurity Intelligence Platform
## Applied Insight | Claude Code implementation brief

**Purpose:** Build a defensive, evidence-driven cybersecurity intelligence and orchestration platform inspired by publicly documented U.S. government cybersecurity projects and relevant industry technologies.

**Evidence boundary:** No public authoritative ranking of the 100 most-used tools at NSA, FBI, CIA, USCYBERCOM and CISA exists. The catalog is a research inventory, not proof of agency deployment or procurement. A = publicly associated with an agency's development, release or disclosure; G = broader government ecosystem, including standards and tested tools; I = industry technology with agency-specific deployment unverified. These labels are provisional from the preceding research summary, not independently re-audited for this brief. Verify primary sources, ownership, licensing, current maintenance, API availability and version compatibility before integration. Historical software may be useful as a design reference only.

## 1. Mission and implementation instructions

Build a multi-tenant platform for authorized defensive security operations, threat intelligence, vulnerability prioritization, digital evidence management, cloud posture and critical infrastructure risk. Connect existing tools rather than rebuilding their capabilities. Make every factual assertion traceable to a source; separate observed facts, inferred relationships and model-generated hypotheses.

Claude Code: inspect the existing repository, dependencies, tests, schemas and deployment configuration before writing code. Preserve working functionality and record architecture decisions. If no repository exists, scaffold a new project. Deliver a small end-to-end working vertical slice first, then incrementally add adapters. Do not claim any integration is operational until tested. Use synthetic or explicitly authorized datasets; no scanning, monitoring or changes outside authorized scope. Do not build covert collection, credential harvesting, exploit execution or autonomous offensive capabilities.

### Agency mission mapping
| Organization | Mission-relevant capability | Public reference examples |
|---|---|---|
| NSA | Cryptography, national security systems, malware analysis | Ghidra, NiFi, Accumulo, SELinux |
| FBI | Cybercrime reporting, digital evidence, investigations | IC3, BACSS; forensic ecosystem |
| CIA | Foreign intelligence and digital analysis | No operational product inventory verified |
| USCYBERCOM | Military cyber defense and training | JCWA, PCTE, Joint Cyber Hunt Kit |
| CISA | Civilian network and critical infrastructure defense | Malcolm, CSET, SCuBA, KEV, Decider |

## 2. Architecture and data flow

```text
Approved public feeds + authorized enterprise telemetry
    -> Connector workers / NiFi (optional)
    -> Validation, normalization, provenance, deduplication
    -> Durable event bus + quarantine / dead-letter queue
    -> PostgreSQL (control plane) + object storage (evidence)
    -> OpenSearch (search) + Neo4j (relationships)
    -> Risk / correlation / defensive analytics
    -> Analyst copilot (retrieval + citations, no direct execution)
    -> Policy gate + human approval + case management
    -> Audited, scoped defensive response or recommendation
```

### Proposed reference stack (replace where existing stack is suitable)
| Layer | Default | Responsibility |
|---|---|---|
| UI | Next.js / TypeScript | Analyst dashboard, cases, source health, graph explorer |
| API | Python / FastAPI | Tenant-scoped REST API, OpenAPI, authorization |
| Workers | Python; NATS JetStream | Durable asynchronous ingestion and retries |
| Transactional data | PostgreSQL | Tenants, cases, approvals, connector metadata |
| Graph | Neo4j | Typed entities, relationships, evidence links |
| Search | OpenSearch | Filtered telemetry and full-text retrieval |
| Evidence | S3-compatible object storage | Encrypted source artifacts, retention policies |
| Intelligence | OpenCTI / MISP adapters | Import/export via supported interfaces |
| Policy | OPA + external identity provider | Deny by default; tenant and action scope |
| Observability | OpenTelemetry, Prometheus, Grafana | Logs, metrics, traces and SLOs |
| Deployment | Docker Compose first | Reproducible local development; Kubernetes later |

Avoid duplicating source platforms unnecessarily. Treat Neo4j as a derived graph projection, with PostgreSQL and immutable source records as the authoritative application state. Use versioned schemas and idempotent outbox/event processing to keep stores consistent.

## 3. Data model, knowledge graph and intelligence

Core entities: Tenant, Asset, Software, Vulnerability, Advisory, Indicator, ThreatActor (public attribution only), MalwareFamily, Technique, DefensiveTechnique, Control, Organization, Sector, Observation, Evidence, Incident, Case, Connector, Finding, Recommendation, Approval, AuditEvent.

Relationships: ASSET_RUNS_SOFTWARE, SOFTWARE_AFFECTED_BY_VULNERABILITY, ADVISORY_DESCRIBES_VULNERABILITY, OBSERVATION_REFERENCES_INDICATOR, OBSERVATION_SUPPORTS_FINDING, TECHNIQUE_MITIGATED_BY_CONTROL, CONTROL_IMPLEMENTED_ON_ASSET, ASSET_BELONGS_TO_SECTOR, INCIDENT_HAS_EVIDENCE, RECOMMENDATION_REQUIRES_APPROVAL. Do not create unsupported causal or attribution relationships. Keep tenant-private and public intelligence in separately scoped namespaces.

Every observation and derived relationship must include source URI or artifact ID, source record ID, observed time, ingestion time, schema version, tenant scope, confidence, evidence status and retention class. Preserve raw input hashes. Distinguish event time from ingestion time; use UTC internally. Use CVE, CWE, CPE, ATT&CK identifiers and STIX IDs when applicable; maintain alias tables, avoid unsafe string-only identity merging, and represent uncertain matches explicitly.

Risk scoring: start with transparent, configurable rules using asset criticality, verified vulnerability applicability, KEV status, available controls and evidence confidence. Unknown exposure is not equivalent to confirmed exposure. Return the component scores, evidence links and explanation; keep risk scoring separate from model confidence. Evaluate with labeled synthetic fixtures. Graph analytics may include dependency mapping, defensive coverage gaps, incident clustering and aggregate centrality, not adversary targeting recommendations.

## 4. Integration strategy and initial priorities

| Priority | Tool | Implementation intent |
|---|---|---|
| 1 | CISA KEV | Import public catalog; validate schema; link CVEs |
| 2 | MITRE ATT&CK | Import versioned public technique data |
| 3 | MITRE D3FEND | Map defensive controls using published relationships |
| 4 | Neo4j | Persist graph projections with scoped queries |
| 5 | OpenCTI | Exchange permitted threat intelligence through supported API |
| 6 | MISP | Import approved indicators and sightings |
| 7 | Malcolm | Import authorized network summaries and alerts |
| 8 | Wazuh | Import endpoint security findings |
| 9 | Suricata | Parse approved EVE JSON alert fixtures |
| 10 | Velociraptor | Import authorized, pre-collected forensic results |
| 11 | CSET | Import authorized assessment results where supported |
| 12 | Apache NiFi | Optional ingestion orchestration adapter |
| 13 | Ghidra | Import precomputed static-analysis reports; isolated lab only |
| 14 | WALKOFF | Historical workflow design reference; assess maintenance |
| 15 | Open Policy Agent | Enforce action scope and approval requirements |

Adapter contract: discover capabilities; authenticate using scoped credentials; fetch incrementally; normalize and validate; emit records with provenance; checkpoint cursors; expose health; handle rate limits; retry transient errors with backoff; quarantine malformed data; redact secrets. For unavailable or licensed tools, provide documented adapter interfaces and explicitly labeled fixtures, not fabricated responses. Public catalog or standard entries are data imports, not service integrations.

### Example API surface
| Endpoint | Behavior |
|---|---|
| GET /v1/connectors | List tenant-visible connectors and health |
| POST /v1/connectors/{id}/sync | Start authorized read-only ingestion |
| GET /v1/findings | Filter by asset, risk, source and status |
| GET /v1/assets/{id}/risk | Explain evidence-backed risk score |
| GET /v1/graph/entities/{id} | Return scoped entity and evidence-linked neighborhood |
| POST /v1/cases | Open an analyst case |
| POST /v1/recommendations/{id}/approve | Record scoped human approval |
| GET /v1/audit-events | Return permitted, paginated audit events |

## 5. Governed autonomy, security and resilience

Default operating mode is read-only and recommendation-only. Agents may summarize findings, correlate evidence, propose defensive remediations, create draft cases and prioritize patch reviews. Agents cannot authorize their own actions, alter policies, access arbitrary secrets or directly invoke administrative tools. Treat all imported text, logs, feeds and model outputs as untrusted content. Validate structured agent outputs against schemas; enforce policy outside the model; scope retrieval by tenant and role; never pass credentials to prompts. Separate duties between analyst, approver and platform administrator.

For any later state-changing integration, require explicit asset ownership, documented scope, least-privilege service accounts, independent human approval, dry-run where supported, expiration, change window, rollback plan and auditable outcome. Fail closed on missing policy or authorization. Critical OT/ICS systems remain passive and recommendation-only; never issue automatic control commands. Store evidence securely, encrypt transport and storage, verify integrity, enforce configurable retention, and log access. Minimize personal information; do not collect unnecessary endpoint or employee data. No cross-tenant correlation of private evidence without explicit consent.

Reliability: implement idempotency keys, transactional outbox, retries, bounded queues, dead-letter handling, connector circuit breakers and replay from approved evidence. Maintain backup/restore procedures, schema migrations, dependency pinning, SBOM and security scanning. Distinguish a stale or failed source from a healthy source reporting no findings.

## 6. Delivery plan and measurable acceptance criteria

| Phase | Scope | Exit criteria |
|---|---|---|
| 0 | Repository audit, threat model, ADRs, tool inventory | Architecture and scope documented; licenses and source evidence tracked |
| 1 | Compose stack, identity, KEV import, asset fixtures, UI | Repeat import creates no duplicates; evidence links and tenant scope verified |
| 2 | ATT&CK/D3FEND graph and risk rules | Versioned data; explainable risk; graph relationships traceable |
| 3 | Network and endpoint adapters | Synthetic fixture ingestion; retries, malformed data and stale feeds tested |
| 4 | Case management and analyst copilot | Evidence citations, abstention, untrusted-input tests, no autonomous actions |
| 5 | Enterprise hardening and sector views | Backup restore, audit export, access tests and deployment docs pass |

Acceptance targets (proposed engineering goals, not existing benchmarks): zero duplicate canonical records on replay; zero cross-tenant records in authorization tests; 100% of displayed findings have source and timestamp; all denied or approved actions produce audit events; malformed payloads are quarantined without crashing ingestion; local setup works using documented commands and fixtures; core read APIs p95 below 500 ms on a documented local 10,000-record test dataset, excluding external service latency. Measure ingestion throughput and graph query latency rather than claiming production scale. CI must run unit, integration, authorization and schema tests.

### Repository deliverables
```text
apps/web/                 # Analyst UI
services/api/             # FastAPI application
services/ingestion/       # Connectors and event workers
packages/contracts/       # Versioned data contracts
packages/graph/           # Graph schemas and projection logic
policies/                 # OPA policies and tests
infra/                    # Compose, migrations, observability
fixtures/                 # Synthetic and permitted public datasets
catalog/                  # 100-item tool registry and evidence metadata
docs/                     # ADRs, threat model, setup, integration notes
tests/                    # Unit, integration, isolation, replay tests
```

Claude: produce a running MVP, README, environment-variable template without secrets, migration scripts, tests, tool registry in JSON or YAML, architecture diagram, and a status matrix marking each connector as planned, fixture-tested, or live-validated. Do not add paid dependencies or production credentials without explicit approval. Report completed work, commands run, test results, limitations, and next steps. Start with KEV + synthetic asset inventory + explainable findings + provenance + tenant-scoped UI.

## 7. Full 100-item reference catalog

Catalog numbering is organizational, not a usage ranking. Include all entries in the registry; do not attempt to deploy every product. Record tool kind (software, platform, service, framework, protocol or data source), evidence classification, source URL, maintenance status, license, access requirements, integration mode and last-verified date. Use the following as a seed inventory.

### NSA-associated projects

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 1 | Ghidra | Reverse engineering and malware analysis | A |
| 2 | GRASSMARLIN | Industrial control network visibility | A |
| 3 | Apache NiFi | Automated data ingestion and processing | A |
| 4 | Apache Accumulo | Distributed storage with fine-grained access controls | A |
| 5 | WALKOFF | Security workflow automation; historical reference | A |
| 6 | Unfetter | Threat analysis and defensive assessment | A |
| 7 | Emissary | Distributed data processing workflows | A |
| 8 | LemonGraph | Graph-based data analysis | A |
| 9 | LemonGrenade | Data-driven analysis automation | A |
| 10 | DataWave | Large-scale ingestion and querying | A |
| 11 | SELinux | Mandatory Linux access control | A |
| 12 | SEAndroid | Android operating system security | A |
| 13 | HIRS | Trusted computing and supply chain validation | A |
| 14 | BAM | Windows binary metadata analysis | A |
| 15 | DCP | File copying and integrity verification | A |
| 16 | SeaBee | Policy-based access control for eBPF objects | A |
| 17 | LOCKLEVEL | Windows security configuration assessment | A |
| 18 | goSecure | Secure VPN communications | A |
| 19 | Maplesyrup | Embedded processor security assessment | A |
| 20 | SIMP | Security configuration and compliance automation | A |

### CISA-associated projects and resources

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 21 | Malcolm | Network traffic analysis and monitoring | A |
| 22 | CSET | IT and OT cybersecurity assessments | A |
| 23 | ScubaGear | Microsoft 365 security assessment | A |
| 24 | ScubaGoggles | Google Workspace security assessment | A |
| 25 | ScubaConnect | Cloud security assessment automation | A |
| 26 | Untitled Goose Tool | Cloud incident investigation | A |
| 27 | Decider | MITRE ATT&CK behavior mapping | A |
| 28 | Logging Made Easy | Centralized logging and threat detection | A |
| 29 | RedEye | Authorized security exercise analysis | A |
| 30 | Vulnrichment | Vulnerability intelligence enrichment | A |
| 31 | Known Exploited Vulnerabilities (KEV) | Vulnerability prioritization catalog | A |
| 32 | Ransomware Readiness Assessment | Ransomware resilience evaluation | A |
| 33 | Cyber Resilience Review | Organizational cybersecurity maturity assessment | A |
| 34 | SSVC | Risk-based vulnerability prioritization methodology | A |
| 35 | Cyber Hygiene Services | External vulnerability assessment service | A |

### FBI and USCYBERCOM platforms

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 36 | BACSS | FBI malware repository and analysis | A |
| 37 | IC3 | FBI cybercrime reporting and intelligence collection | A |
| 38 | JCWA | Joint military cyberspace systems architecture | A |
| 39 | PCTE | Persistent cybersecurity training environment | A |
| 40 | Joint Cyber Hunt Kit | Deployable defensive investigation platform | A |

### Network security and intrusion detection

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 41 | Wireshark | Network packet analysis | I |
| 42 | Zeek | Network security monitoring | G |
| 43 | Suricata | Network intrusion detection | G |
| 44 | Snort | Intrusion detection and prevention | I |
| 45 | Security Onion | Integrated network security monitoring | I |
| 46 | Arkime | Network packet capture and indexing | I |
| 47 | tcpdump | Network traffic inspection | I |
| 48 | NetBox | Network infrastructure inventory | I |
| 49 | ntopng | Network traffic analytics | I |
| 50 | Cisco Secure Network Analytics | Enterprise network threat detection | I |

### Digital forensics and malware analysis

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 51 | Autopsy | Digital forensic investigations | G |
| 52 | The Sleuth Kit | Disk and filesystem forensics | G |
| 53 | Forensic Toolkit (FTK) | Digital evidence examination | G |
| 54 | EnCase Forensic | Computer forensic investigation | I |
| 55 | Cellebrite Digital Collector | Digital evidence acquisition | G |
| 56 | Magnet AXIOM | Digital evidence analysis | I |
| 57 | Volatility | Memory forensics | I |
| 58 | Velociraptor | Endpoint forensics and incident response | I |
| 59 | YARA | Malware classification and detection | I |
| 60 | REMnux | Malware analysis environment | I |

### Security operations and endpoint protection

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 61 | Splunk Enterprise Security | Security information and event management | I |
| 62 | Microsoft Sentinel | Cloud SIEM and security automation | I |
| 63 | Elastic Security | Security analytics and threat detection | I |
| 64 | IBM QRadar | Enterprise security event analysis | I |
| 65 | Google Security Operations | Large-scale security analytics | I |
| 66 | Wazuh | Open-source security monitoring | I |
| 67 | CrowdStrike Falcon | Endpoint detection and response | I |
| 68 | Microsoft Defender for Endpoint | Endpoint security | I |
| 69 | SentinelOne Singularity | Automated endpoint protection | I |
| 70 | Cortex XSOAR | Security orchestration and incident response | I |

### Threat intelligence and knowledge graphs

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 71 | MITRE ATT&CK | Adversary behavior knowledge base | G |
| 72 | MITRE D3FEND | Defensive cybersecurity knowledge graph | G |
| 73 | MITRE CAPEC | Attack pattern classification | G |
| 74 | MISP | Threat intelligence sharing | I |
| 75 | OpenCTI | Graph-based threat intelligence | I |
| 76 | STIX | Structured threat intelligence standard | G |
| 77 | TAXII | Threat intelligence exchange protocol | G |
| 78 | VirusTotal | Malware and file reputation intelligence | I |
| 79 | Recorded Future | Commercial threat intelligence | I |
| 80 | Neo4j | Graph-based intelligence analysis | I |

### Vulnerability management and compliance

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 81 | Tenable Nessus | Vulnerability assessment | I |
| 82 | Greenbone OpenVAS | Open-source vulnerability management | I |
| 83 | Qualys VMDR | Enterprise vulnerability management | I |
| 84 | Rapid7 InsightVM | Vulnerability risk assessment | I |
| 85 | OpenSCAP | Automated security compliance | G |
| 86 | SCAP Security Guide | Security configuration baselines | G |
| 87 | DISA STIG Viewer | Government security baseline evaluation | G |
| 88 | NIST National Vulnerability Database | Vulnerability intelligence database | G |
| 89 | Trivy | Container and software vulnerability detection | I |
| 90 | OWASP Dependency-Check | Software dependency security | I |

### Cloud security, zero trust and critical infrastructure

| # | Tool / resource | Purpose | Evidence |
|---:|---|---|---|
| 91 | AWS GuardDuty | Cloud threat detection | I |
| 92 | AWS Security Hub | Cloud security posture management | I |
| 93 | Microsoft Defender for Cloud | Cloud workload protection | I |
| 94 | Google Security Command Center | Cloud security risk management | I |
| 95 | Prowler | Cloud security and compliance assessment | I |
| 96 | Open Policy Agent | Policy-based authorization | I |
| 97 | HashiCorp Vault | Secrets and cryptographic key management | I |
| 98 | Dragos Platform | Industrial cybersecurity and threat detection | I |
| 99 | Claroty xDome | Cyber-physical systems security | I |
| 100 | Nozomi Networks Guardian | Industrial network threat monitoring | I |

## 8. Primary source starting points and verification requirements

These links are research entry points, not individual proof of agency deployment. For each registry record, capture the exact primary-source URL and supporting statement before elevating its evidence classification. If a source cannot be verified, mark the item unverified. SCAP Security Guide is conservatively classified G in this document rather than A.

| Source | URL |
|---|---|
| NSA open-source catalog | https://code.nsa.gov/ |
| NSA GitHub | https://github.com/NationalSecurityAgency |
| CISA GitHub | https://github.com/cisagov |
| CISA Cyber Resource Hub | https://www.cisa.gov/cyber-resource-hub |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FBI Cyber Division | https://www.fbi.gov/investigate/cyber |
| FBI IC3 | https://www.ic3.gov/ |
| CIA | https://www.cia.gov/ |
| USCYBERCOM | https://www.cybercom.mil/ |
| DoD Cyber Crime Center | https://www.dc3.mil/ |
| NIST forensic tool catalog | https://toolcatalog.nist.gov/ |
| MITRE ATT&CK | https://attack.mitre.org/ |
| MITRE D3FEND | https://d3fend.mitre.org/ |
| MITRE CAPEC | https://capec.mitre.org/ |
| NIST NVD | https://nvd.nist.gov/ |
| DISA Cyber Exchange | https://public.cyber.mil/ |

**Final instruction to Claude:** Treat the catalog as the research backlog and the phased architecture as the implementation mandate. Build a defensible, testable and auditable platform, not a replica of classified systems. Clearly distinguish live integrations, simulations, design references and unsupported proprietary tools.
