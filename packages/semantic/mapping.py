"""Deterministic mapping between PostgreSQL records and RDF.

The tables below are the whole mapping: which query supplies a kind of entity, which class it
becomes and which column becomes which property. Queries are constants and run on the caller's
tenant connection, so row-level security decides what they return. Nothing is taken from a caller.

A relationship is exported twice: as a plain triple, and as a ``core:Assertion`` saying what kind
of claim it is. The kind is fixed per relationship here and is never upgraded.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Any
from urllib.parse import quote
from uuid import UUID

from rdflib import RDF, XSD, Graph, Literal, URIRef

from packages.aigov.projected import COMPONENT_STATE, RESOURCE_LABEL
from packages.core.db import rows
from packages.detection.attack import RULE_TECHNIQUES
from packages.semantic.registry import STANDARD_PREFIXES, prefixes

MAPPING_VERSION = "semantic-mapping-1.5"
INSTANCE_BASE = "urn:acip:tenant:"
REFERENCE_BASE = "urn:acip:ref:"


def iri(curie: str) -> URIRef:
    p, local = curie.split(":", 1)
    return URIRef({**prefixes(), **STANDARD_PREFIXES}[p] + local)


def tenant_iri(tenant_id: Any) -> URIRef:
    return URIRef(f"{INSTANCE_BASE}{UUID(str(tenant_id))}")


def entity_iri(tenant_id: Any, kind: str, entity_id: Any) -> URIRef:
    return URIRef(f"{INSTANCE_BASE}{UUID(str(tenant_id))}:{kind}:{UUID(str(entity_id))}")


def reference_iri(kind: str, external_id: str) -> URIRef:
    return URIRef(f"{REFERENCE_BASE}{kind}:{quote(external_id, safe='')}")


def assertion_iri(tenant_id: Any, s: URIRef, p: URIRef, o: URIRef) -> URIRef:
    digest = hashlib.sha256(f"{s} {p} {o}".encode()).hexdigest()[:32]
    return URIRef(f"{INSTANCE_BASE}{UUID(str(tenant_id))}:assertion:{digest}")


@dataclass(frozen=True)
class Field:
    column: str
    prop: str
    datatype: str = "string"            # string, integer, decimal, boolean, dateTime, date, anyURI, strings, concept
    concepts: tuple[tuple[str, str], ...] = ()     # stored value -> concept curie, for datatype "concept"


@dataclass(frozen=True)
class EntityMap:
    kind: str
    cls: str
    table: str
    sql: str
    fields: tuple[Field, ...]
    scope: str = "tenant"               # tenant, or reference (shared, no tenant)
    key: str = "id"                     # column that identifies the record
    assertion_kind: str | None = None   # for entities that are themselves a qualified statement
    links: tuple[tuple[str, str, str], ...] = ()   # (column holding an id, property, kind of the target); a NULL id gives no triple
    params: tuple[tuple[str, Any], ...] = ()       # constant bind values the query needs besides :lim
    note: str = ""


@dataclass(frozen=True)
class RelationMap:
    name: str
    predicate: str
    src_kind: str
    dst_kind: str
    assertion_kind: str
    table: str
    sql: str                            # returns src, dst and optionally confidence, basis, observed_at, review_status
    qualifiers: tuple[Field, ...] = ()
    params: tuple[tuple[str, Any], ...] = ()
    note: str = ""


COMMON = (Field("created_at", "core:createdAt", "dateTime"), Field("updated_at", "core:modifiedAt", "dateTime"),
          Field("version", "core:recordVersion", "integer"), Field("source", "core:sourceSystem"))
DATA_LABEL = Field("data_label", "core:dataLabel", "concept", (("synthetic", "core:Synthetic"), ("imported", "core:Imported")))
LIVE_COMPONENT = "c.removed_at IS NULL"
# Which technique each shipped rule's author says the rule resembles, as two parallel arrays the queries
# unnest. They come from the rule definitions in the code, never from a caller.
_RULE_PAIRS = sorted((rule, technique) for rule, techniques in RULE_TECHNIQUES.items() for technique in techniques)
RULE_MAP_PARAMS = (("map_rules", [r for r, _ in _RULE_PAIRS]), ("map_techniques", [t for _, t in _RULE_PAIRS]))
RULE_MAP = "unnest(CAST(:map_rules AS text[]), CAST(:map_techniques AS text[])) AS m(rule_id, technique)"
ALERT_NOTE = "Events, the alert's reasons and its evidence payload are not exported."

AI_NOTE = "As declared in the AI inventory; no run, decision or event is exported."
AI_LINK = "'ai-inventory' AS basis"
AI_REQUESTED = ("Derived from stored decision records: at least one decision was asked from this service for the pair, whatever the "
                "answer was. Not a declaration and not an observation of a call or a transfer; no decision is exported.")

ENTITIES: tuple[EntityMap, ...] = (
    EntityMap("asset", "asset:Asset", "assets",
              """SELECT id, external_id, name, asset_type, environment, owner, criticality, lifecycle, tags, internet_exposed,
                        safety_class, data_label, provenance->>'source' AS source, created_at, updated_at, version
                 FROM assets ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("asset_type", "asset:assetType"),
               Field("environment", "asset:environment"), Field("owner", "core:ownerName"),
               Field("criticality", "core:criticality", "integer"), Field("lifecycle", "asset:lifecycle"),
               Field("tags", "asset:tag", "strings"), Field("internet_exposed", "asset:internetExposed", "boolean"),
               Field("safety_class", "asset:safetyClass", "concept",
                     (("standard", "asset:Standard"), ("ot", "asset:OperationalTechnology"), ("safety_critical", "asset:SafetyCritical"))),
               DATA_LABEL, *COMMON)),
    EntityMap("component", "asset:SoftwareComponent", "software_components",
              f"""SELECT c.id, c.name, c.vendor, c.product, c.component_version, c.purl, c.cpe,
                         c.provenance->>'source' AS source, c.created_at, c.updated_at, c.version
                  FROM software_components c WHERE {LIVE_COMPONENT} ORDER BY c.id LIMIT :lim""",
              (Field("name", "core:name"), Field("vendor", "asset:vendor"), Field("product", "asset:product"),
               Field("component_version", "asset:componentVersion"), Field("purl", "asset:purl"), Field("cpe", "asset:cpe"), *COMMON),
              note="Components an import has since marked as removed are left out, with their findings."),
    EntityMap("service", "svc:BusinessService", "business_services",
              """SELECT id, external_id, name, owner, criticality, rto_minutes, rpo_minutes, data_label,
                        provenance->>'source' AS source, created_at, updated_at, version
                 FROM business_services ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("owner", "core:ownerName"),
               Field("criticality", "core:criticality", "integer"), Field("rto_minutes", "svc:rtoMinutes", "integer"),
               Field("rpo_minutes", "svc:rpoMinutes", "integer"), DATA_LABEL, *COMMON)),
    EntityMap("vulnerability", "vuln:Vulnerability", "vulnerabilities",
              f"""SELECT v.external_id, v.title, v.description, v.cvss_score, v.cvss_vector, v.epss, v.epss_date, v.kev_listed,
                         v.aliases, v.namespace
                  FROM vulnerabilities v WHERE v.id IN (
                    SELECT f.vulnerability_id FROM vulnerability_findings f JOIN software_components c ON c.id = f.component_id
                    WHERE {LIVE_COMPONENT})
                  ORDER BY v.external_id LIMIT :lim""",
              (Field("title", "core:name"), Field("description", "core:description"), Field("cvss_score", "vuln:cvssScore", "decimal"),
               Field("cvss_vector", "vuln:cvssVector"), Field("epss", "vuln:epssScore", "decimal"),
               Field("epss_date", "vuln:epssDate", "date"), Field("kev_listed", "vuln:knownExploited", "boolean"),
               Field("aliases", "vuln:alias", "strings"),
               Field("namespace", "core:dataLabel", "concept", (("public", "core:Public"), ("synthetic", "core:Synthetic")))),
              scope="reference", key="external_id",
              note="Only the vulnerability records this tenant's findings refer to. The loaded reference data is a subset."),
    EntityMap("finding", "vuln:VulnerabilityFinding", "vulnerability_findings",
              f"""SELECT f.id, f.asset_id, f.component_id, v.external_id AS vulnerability, f.match_basis, f.confidence, f.status,
                         f.first_seen, f.last_seen, f.created_at, f.updated_at, f.version
                  FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
                  JOIN software_components c ON c.id = f.component_id
                  WHERE {LIVE_COMPONENT} ORDER BY f.id LIMIT :lim""",
              (Field("match_basis", "core:basis"), Field("confidence", "core:confidence", "decimal"),
               Field("status", "vuln:findingStatus", "concept",
                     (("candidate", "vuln:Candidate"), ("open", "vuln:Open"), ("resolved", "vuln:Resolved"),
                      ("false_positive", "vuln:FalsePositive"))),
               Field("first_seen", "vuln:firstSeen", "dateTime"), Field("last_seen", "vuln:lastSeen", "dateTime"),
               Field("created_at", "core:createdAt", "dateTime"), Field("updated_at", "core:modifiedAt", "dateTime"),
               Field("version", "core:recordVersion", "integer")),
              assertion_kind="core:Inferred",
              links=(("asset_id", "vuln:onAsset", "asset"), ("component_id", "vuln:affectsComponent", "component"),
                     ("vulnerability", "vuln:referencesVulnerability", "vulnerability")),
              note="A finding is the matcher's inference. It is exported as inferred whatever its status."),
    EntityMap("evidence", "ev:Evidence", "evidence",
              """SELECT id, uri, sha256, collected_at, classification, valid_until, description, size_bytes,
                        provenance->>'source' AS source, created_at, updated_at, version
                 FROM evidence ORDER BY id LIMIT :lim""",
              (Field("uri", "ev:locator"), Field("sha256", "ev:sha256"), Field("collected_at", "ev:collectedAt", "dateTime"),
               Field("classification", "core:classification"), Field("valid_until", "ev:validUntil", "dateTime"),
               Field("description", "core:description"), Field("size_bytes", "ev:sizeBytes", "integer"), *COMMON),
              note="The custody trail and the content are not exported."),
    EntityMap("control", "ctl:SecurityControl", "controls",
              """SELECT id, framework, framework_version, control_ref, title, description, source_url, owner, data_label,
                        provenance->>'source' AS source, created_at, updated_at, version
                 FROM controls ORDER BY id LIMIT :lim""",
              (Field("framework", "ctl:framework"), Field("framework_version", "ctl:frameworkVersion"),
               Field("control_ref", "ctl:controlRef"), Field("title", "core:name"), Field("description", "core:description"),
               Field("source_url", "ctl:sourceUrl", "anyURI"), Field("owner", "core:ownerName"), DATA_LABEL, *COMMON),
              note="The evidence status is derived when the export is made and added as ctl:statusAtExport; it is not a column."),
    EntityMap("obligation", "ctl:Obligation", "obligations",
              """SELECT id, obligation_ref, obligation_version, title, kind, jurisdiction, source_url, citation, effective_date,
                        scope, owner, applicability, applicability_rationale, data_label,
                        provenance->>'source' AS source, created_at, updated_at, version
                 FROM obligations ORDER BY id LIMIT :lim""",
              (Field("obligation_ref", "ctl:obligationRef"), Field("obligation_version", "ctl:obligationVersion"),
               Field("title", "core:name"),
               Field("kind", "ctl:obligationKind", "concept",
                     (("binding_law", "ctl:BindingLaw"), ("contract", "ctl:Contract"),
                      ("voluntary_framework", "ctl:VoluntaryFramework"), ("internal_policy", "ctl:InternalPolicy"))),
               Field("jurisdiction", "ctl:jurisdiction"), Field("source_url", "ctl:sourceUrl", "anyURI"),
               Field("citation", "ctl:citation"), Field("effective_date", "ctl:effectiveDate", "date"),
               Field("scope", "ctl:scopeStatement"), Field("owner", "core:ownerName"),
               Field("applicability", "ctl:applicability", "concept",
                     (("not_reviewed", "ctl:NotReviewed"), ("applicable", "ctl:Applicable"), ("not_applicable", "ctl:NotApplicable"))),
               Field("applicability_rationale", "ctl:applicabilityRationale"), DATA_LABEL, *COMMON),
              note="The tenant's own record of an obligation, not the source text. The status is derived when the export is made "
                   "and added as ctl:obligationStatusAtExport; it describes evidence on file, not legal compliance."),
    EntityMap("identity", "idn:Identity", "identities",
              """SELECT id, external_id, principal_type, display_name, status, roles,
                        provenance->>'source' AS source, created_at, updated_at, version
                 FROM identities ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"),
               Field("principal_type", "idn:principalType", "concept",
                     (("human", "idn:Human"), ("service", "idn:Service"), ("agent", "idn:Agent"))),
               Field("display_name", "core:name"), Field("status", "idn:accountStatus"), Field("roles", "idn:role", "strings"),
               *COMMON),
              note="As listed in the inventory. No sign-in or use is recorded."),
    EntityMap("technique", "det:Technique", "techniques",
              f"""SELECT t.external_id, t.name, t.tactics, t.is_subtechnique, t.parent_external_id, t.url, 'public' AS namespace
                  FROM techniques t WHERE t.external_id IN (SELECT m.technique FROM alerts a JOIN {RULE_MAP} ON m.rule_id = a.rule_id)
                  ORDER BY t.external_id LIMIT :lim""",
              (Field("name", "core:name"), Field("tactics", "det:tactic", "strings"),
               Field("is_subtechnique", "det:isSubtechnique", "boolean"), Field("parent_external_id", "det:parentTechniqueId"),
               Field("url", "det:referenceUrl", "anyURI"),
               Field("namespace", "core:dataLabel", "concept", (("public", "core:Public"),))),
              scope="reference", key="external_id", params=RULE_MAP_PARAMS,
              note="Only techniques that a rule behind one of this tenant's alerts is mapped to. The loaded reference data is a subset."),
    EntityMap("alert", "det:Alert", "alerts",
              """SELECT id, rule_id, rule_version, severity, status, disposition, asset_id, finding_id, title, window_start,
                        window_end, kev_escalation, priority, created_at, updated_at, version
                 FROM alerts ORDER BY id LIMIT :lim""",
              (Field("rule_id", "det:ruleId"), Field("rule_version", "det:ruleVersion"), Field("severity", "det:severity"),
               Field("status", "det:alertStatus"), Field("disposition", "det:disposition"), Field("title", "core:name"),
               Field("window_start", "det:windowStart", "dateTime"), Field("window_end", "det:windowEnd", "dateTime"),
               Field("kev_escalation", "det:knownExploitedEscalation", "boolean"), Field("priority", "det:priority", "decimal"),
               Field("created_at", "core:createdAt", "dateTime"), Field("updated_at", "core:modifiedAt", "dateTime"),
               Field("version", "core:recordVersion", "integer")),
              assertion_kind="core:Inferred",
              links=(("asset_id", "det:raisedOn", "asset"), ("finding_id", "det:derivedFromFinding", "finding")),
              note="An alert is the rule's inference and is exported as inferred whatever a person decided. " + ALERT_NOTE),
    EntityMap("incident", "det:Incident", "incidents",
              """SELECT id, title, status, severity, disposition, created_at, updated_at, version
                 FROM incidents ORDER BY id LIMIT :lim""",
              (Field("title", "core:name"), Field("status", "det:incidentStatus"), Field("severity", "det:severity"),
               Field("disposition", "det:disposition"),
               Field("created_at", "core:createdAt", "dateTime"), Field("updated_at", "core:modifiedAt", "dateTime"),
               Field("version", "core:recordVersion", "integer")),
              note="The summary, the timeline and the owner are not exported."),
    EntityMap("ai_agent", "ai:Agent", "ai_agents",
              """SELECT id, external_id, name, status, approval_state, data_label, 'ai-inventory' AS source, created_at, updated_at, version
                 FROM ai_agents ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("status", "ai:agentStatus"),
               Field("approval_state", "ai:approvalState"), DATA_LABEL, *COMMON),
              note=AI_NOTE + " The purpose, the owner and the model fields are not exported."),
    EntityMap("ai_tool", "ai:Tool", "ai_tools",
              """SELECT id, external_id, name, tool_version, status, data_label, 'ai-inventory' AS source, created_at, updated_at, version
                 FROM ai_tools ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("tool_version", "ai:toolVersion"),
               Field("status", "ai:toolStatus"), DATA_LABEL, *COMMON),
              note=AI_NOTE + " The manifest digest, the server reference and the action list are not exported."),
    EntityMap("ai_destination", "ai:Destination", "ai_destinations",
              """SELECT id, external_id, name, kind, status, max_classification, data_label, 'ai-inventory' AS source,
                        created_at, updated_at, version
                 FROM ai_destinations ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("kind", "ai:destinationKind"),
               Field("status", "ai:destinationStatus"), Field("max_classification", "ai:maxClassification"), DATA_LABEL, *COMMON),
              note=AI_NOTE + " The current status only; earlier revisions are not exported."),
    EntityMap("ai_component", "ai:Component", "ai_components",
              """SELECT id, external_id, name, comp_version, kind, """ + COMPONENT_STATE + """ AS approval_state, data_label,
                        'ai-components' AS source, created_at, updated_at, version
                 FROM ai_components ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("name", "core:name"), Field("comp_version", "ai:componentVersion"),
               Field("kind", "ai:componentKind"), Field("approval_state", "ai:componentApprovalState"), DATA_LABEL, *COMMON),
              note="As an imported component document listed it; the approval state reads approval_outdated when the stated digest "
                   "is no longer the approved one. The digests, the supplier, the license, the provenance text and "
                   "the dependency list are not exported."),
    EntityMap("ai_document", "ai:Document", "ai_documents",
              """SELECT id, external_id, doc_version, classification, trust_label, status, data_label, 'ai-documents' AS source,
                        created_at, updated_at, version
                 FROM ai_documents ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("doc_version", "ai:documentVersion"),
               Field("classification", "ai:documentClassification"), Field("trust_label", "ai:trustLabel"),
               Field("status", "ai:documentStatus"), DATA_LABEL, *COMMON),
              note="The record's labels and state. The source reference and the content digest are not exported; no content is held."),
    EntityMap("ai_cloud_resource", "ai:CloudResource", "ai_cloud_resources",
              """SELECT r.id, """ + RESOURCE_LABEL + """ AS resource_label, r.provider, r.resource_type, r.last_exported_at, r.data_label,
                        'cloud-listing' AS source,
                        r.created_at, r.updated_at, r.version
                 FROM ai_cloud_resources r
                 WHERE r.id IN (SELECT l.resource_id FROM ai_cloud_links l WHERE l.withdrawn_at IS NULL) ORDER BY r.id LIMIT :lim""",
              (Field("resource_label", "core:externalIdentifier"), Field("provider", "ai:cloudProvider"),
               Field("resource_type", "ai:resourceType"), Field("last_exported_at", "ai:lastListedAt", "dateTime"), DATA_LABEL, *COMMON),
              note="Only a listed resource that a person linked to an agent, while the link stands. Its identifier is given as "
                   "its type and last segment: the full identifier holds the account, subscription or project, which is not "
                   "exported, and neither are the region and the owner tag. The listing is an inventory with a date, not coverage."),
    EntityMap("ai_delegation", "ai:Delegation", "ai_delegations",
              """SELECT id, external_id, classification_ceiling, starts_at, expires_at, revoked_at, data_label,
                        'ai-inventory' AS source, created_at, updated_at, version
                 FROM ai_delegations ORDER BY id LIMIT :lim""",
              (Field("external_id", "core:externalIdentifier"), Field("classification_ceiling", "ai:classificationCeiling"),
               Field("starts_at", "ai:startsAt", "dateTime"), Field("expires_at", "ai:expiresAt", "dateTime"),
               Field("revoked_at", "ai:revokedAt", "dateTime"), DATA_LABEL, *COMMON),
              note=AI_NOTE + " The purpose, the task, the delegator's free-text reference, permitted actions and resources, and "
                             "the call budget are not exported. Whether a delegation applies is decided per request."),
)

RELATIONS: tuple[RelationMap, ...] = (
    RelationMap("hosts", "asset:hosts", "asset", "component", "core:ImportedClaim", "software_components",
                f"""SELECT c.asset_id AS src, c.id AS dst, c.provenance->>'source' AS basis, c.updated_at AS observed_at
                    FROM software_components c WHERE {LIVE_COMPONENT} ORDER BY c.id LIMIT :lim""",
                note="Stated by an inventory or SBOM import; the platform did not inspect the asset."),
    RelationMap("supports", "svc:supports", "asset", "service", "core:Declared", "asset_services",
                "SELECT asset_id AS src, service_id AS dst, 'asset_services' AS basis FROM asset_services ORDER BY id LIMIT :lim"),
    RelationMap("depends_on", "svc:dependsOn", "service", "service", "core:Declared", "service_dependencies",
                """SELECT service_id AS src, depends_on_id AS dst, confidence, 'service_dependencies' AS basis,
                          dependency_type, redundant FROM service_dependencies ORDER BY id LIMIT :lim""",
                (Field("dependency_type", "svc:dependencyType"), Field("redundant", "svc:redundant", "boolean")),
                note="Confidence is the value given with the declaration."),
    RelationMap("applies_to", "ctl:appliesTo", "control", "asset", "core:Declared", "control_assets",
                "SELECT control_id AS src, asset_id AS dst, 'control_assets' AS basis FROM control_assets ORDER BY id LIMIT :lim",
                note="Scope, not deployment."),
    RelationMap("evidence_supports", "ctl:supports", "evidence", "control", "core:Declared", "control_evidence",
                """SELECT evidence_id AS src, control_id AS dst, 'control_evidence' AS basis, reviewed_at AS observed_at, review_status
                   FROM control_evidence WHERE review_status = 'accepted' AND result = 'pass' ORDER BY id LIMIT :lim""",
                note="Only links a second person accepted. Accepted evidence is not proof that the control works."),
    RelationMap("evidence_contradicts", "ctl:contradicts", "evidence", "control", "core:Declared", "control_evidence",
                """SELECT evidence_id AS src, control_id AS dst, 'control_evidence' AS basis, reviewed_at AS observed_at, review_status
                   FROM control_evidence WHERE review_status = 'accepted' AND result = 'fail' ORDER BY id LIMIT :lim""",
                note="Only links a second person accepted."),
    RelationMap("requires", "ctl:requires", "obligation", "control", "core:Declared", "obligation_controls",
                """SELECT obligation_id AS src, control_id AS dst, 'obligation_controls' AS basis, reviewed_at AS observed_at,
                          mapping_status AS review_status
                   FROM obligation_controls WHERE mapping_status = 'reviewed' ORDER BY id LIMIT :lim""",
                note="Only mappings a second person reviewed. Draft mappings are left out, as they are when a status is derived."),
    RelationMap("authorized_for", "idn:authorizedFor", "identity", "asset", "core:Declared", "identity_assets",
                "SELECT identity_id AS src, asset_id AS dst, basis FROM identity_assets ORDER BY id LIMIT :lim",
                note="Documented entitlement from the inventory, not observed access."),
    RelationMap("groups", "det:groups", "incident", "alert", "core:Declared", "incident_alerts",
                """SELECT incident_id AS src, alert_id AS dst, 'incident_alerts' AS basis, created_at AS observed_at
                   FROM incident_alerts ORDER BY id LIMIT :lim""",
                note="A person put the alert into the incident."),
    RelationMap("resembles", "det:resembles", "alert", "technique", "core:Inferred", "alerts",
                f"""SELECT a.id AS src, m.technique AS dst, 'rule mapping ' || a.rule_id || '@' || a.rule_version AS basis,
                           a.created_at AS observed_at
                    FROM alerts a JOIN {RULE_MAP} ON m.rule_id = a.rule_id JOIN techniques t ON t.external_id = m.technique
                    ORDER BY a.id, m.technique LIMIT :lim""",
                params=RULE_MAP_PARAMS,
                note="The rule author's claim that the rule's pattern resembles the technique. Nothing was observed being done. "
                     "A mapped technique that is missing from the loaded reference subset is left out."),
    RelationMap("ai_uses_component", "ai:usesComponent", "ai_agent", "ai_component", "core:Declared", "ai_components",
                """SELECT a.id AS src, c.id AS dst, 'ai-components' AS basis FROM ai_components c
                   JOIN ai_agents a ON jsonb_exists(c.used_by_agents, a.external_id) ORDER BY a.id, c.id LIMIT :lim""",
                note="What an imported component document names for the agent; nobody observed the component being loaded."),
    RelationMap("ai_may_retrieve", "ai:mayRetrieve", "ai_agent", "ai_document", "core:Declared", "ai_documents",
                """SELECT a.id AS src, d.id AS dst, 'ai-documents' AS basis FROM ai_documents d
                   JOIN ai_agents a ON jsonb_exists(d.allowed_agents, a.external_id) ORDER BY a.id, d.id LIMIT :lim""",
                note="Permission on record; it does not say the agent read the document."),
    RelationMap("ai_stated_link", "ai:statedLinkTo", "ai_cloud_resource", "ai_agent", "core:Declared", "ai_cloud_links",
                """SELECT resource_id AS src, agent_id AS dst, 'ai_cloud_links' AS basis, min(created_at) AS observed_at
                   FROM ai_cloud_links WHERE withdrawn_at IS NULL GROUP BY resource_id, agent_id ORDER BY resource_id, agent_id LIMIT :lim""",
                note="One person's statement that the agent runs on, or uses, the listed resource. Standing links only."),
    RelationMap("ai_requested_tool", "ai:requestedTool", "ai_agent", "ai_tool", "core:Inferred", "ai_decisions",
                """SELECT q.agent_id AS src, t.id AS dst, 'ai-decisions-requested' AS basis, q.first_at AS observed_at
                   FROM (SELECT agent_id, tool_ref, tool_version, min(decided_at) AS first_at FROM ai_decisions
                         WHERE agent_id IS NOT NULL GROUP BY agent_id, tool_ref, tool_version) q
                   JOIN ai_tools t ON t.external_id = q.tool_ref AND t.tool_version = q.tool_version
                   ORDER BY q.agent_id, t.id LIMIT :lim""",
                note=AI_REQUESTED),
    RelationMap("ai_requested_destination", "ai:requestedDestination", "ai_agent", "ai_destination", "core:Inferred", "ai_decisions",
                """SELECT q.agent_id AS src, x.id AS dst, 'ai-decisions-requested' AS basis, q.first_at AS observed_at
                   FROM (SELECT agent_id, destination_ref, min(decided_at) AS first_at FROM ai_decisions
                         WHERE agent_id IS NOT NULL AND destination_ref IS NOT NULL GROUP BY agent_id, destination_ref) q
                   JOIN ai_destinations x ON x.external_id = q.destination_ref
                   ORDER BY q.agent_id, x.id LIMIT :lim""",
                note=AI_REQUESTED),
    RelationMap("ai_runs_on", "ai:runsOn", "ai_agent", "asset", "core:Declared", "ai_agents",
                f"SELECT id AS src, asset_id AS dst, {AI_LINK} FROM ai_agents WHERE asset_id IS NOT NULL ORDER BY id LIMIT :lim",
                note="Where the inventory says the agent runs; not an observation."),
    RelationMap("ai_acts_as", "ai:actsAs", "ai_agent", "identity", "core:Declared", "ai_agents",
                f"SELECT id AS src, identity_id AS dst, {AI_LINK} FROM ai_agents WHERE identity_id IS NOT NULL ORDER BY id LIMIT :lim",
                note="The identity the inventory names for the agent; no sign-in is recorded."),
    RelationMap("ai_delegates_to", "ai:delegatesTo", "ai_delegation", "ai_agent", "core:Declared", "ai_delegations",
                f"SELECT id AS src, agent_id AS dst, {AI_LINK} FROM ai_delegations ORDER BY id LIMIT :lim"),
    RelationMap("ai_delegated_by", "ai:delegatedBy", "ai_delegation", "identity", "core:Declared", "ai_delegations",
                f"""SELECT id AS src, delegator_identity_id AS dst, {AI_LINK} FROM ai_delegations
                    WHERE delegator_identity_id IS NOT NULL ORDER BY id LIMIT :lim""",
                note="Only when the record names an inventory identity as delegator."),
    RelationMap("ai_narrows", "ai:narrows", "ai_delegation", "ai_delegation", "core:Declared", "ai_delegations",
                f"SELECT id AS src, parent_id AS dst, {AI_LINK} FROM ai_delegations WHERE parent_id IS NOT NULL ORDER BY id LIMIT :lim"),
    RelationMap("ai_permits_tool", "ai:permitsTool", "ai_delegation", "ai_tool", "core:Declared", "ai_delegations",
                f"""SELECT d.id AS src, t.id AS dst, {AI_LINK} FROM ai_delegations d
                    JOIN ai_tools t ON jsonb_exists(d.allowed_tools, t.external_id) ORDER BY d.id, t.id LIMIT :lim""",
                note="Every recorded version of a tool the delegation names. Permission on record, not use."),
    RelationMap("ai_permits_destination", "ai:permitsDestination", "ai_delegation", "ai_destination", "core:Declared", "ai_delegations",
                f"""SELECT d.id AS src, x.id AS dst, {AI_LINK} FROM ai_delegations d
                    JOIN ai_destinations x ON jsonb_exists(d.destination_refs, x.external_id) ORDER BY d.id, x.id LIMIT :lim""",
                note="Permission on record; nothing says data was sent."),
)

ENTITY_BY_KIND = {e.kind: e for e in ENTITIES}
STATUS_CONCEPTS = {"not_assessed": "ctl:NotAssessed", "unknown": "ctl:Unknown", "pass": "ctl:Pass", "fail": "ctl:Fail",
                   "exception": "ctl:Exception", "expired": "ctl:Expired",
                   "not_applicable": "ctl:ReviewedNotApplicable"}
_XSD = {"string": XSD.string, "integer": XSD.integer, "decimal": XSD.decimal, "boolean": XSD.boolean,
        "dateTime": XSD.dateTime, "date": XSD.date, "anyURI": XSD.anyURI}


def _literal(value: Any, datatype: str) -> Literal:
    if datatype == "dateTime":
        dt = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        return Literal(dt.astimezone(UTC).isoformat(timespec="microseconds"), datatype=XSD.dateTime)
    if datatype == "date":
        return Literal(value.isoformat() if isinstance(value, date) else str(value), datatype=XSD.date)
    if datatype == "decimal":
        return Literal(format(Decimal(str(value)).normalize(), "f"), datatype=XSD.decimal)
    if datatype == "boolean":
        return Literal("true" if value else "false", datatype=XSD.boolean)
    if datatype == "integer":
        return Literal(str(int(value)), datatype=XSD.integer)
    # A plain literal is an xsd:string in RDF 1.1; writing it plain keeps SPARQL string matches simple.
    return Literal(str(value)) if datatype == "string" else Literal(str(value), datatype=_XSD[datatype])


def field_triples(subject: URIRef, f: Field, value: Any) -> list[tuple[URIRef, URIRef, Any]]:
    """Triples for one column value. A missing value produces nothing: absence stays absence."""
    if value is None or value == "" or value == []:
        return []
    p = iri(f.prop)
    if f.datatype == "strings":
        return [(subject, p, Literal(str(v))) for v in sorted({str(v) for v in value})]
    if f.datatype == "concept":
        concept = dict(f.concepts).get(str(value))
        if concept is None:
            raise ValueError(f"{f.column}={value!r} has no concept in mapping {MAPPING_VERSION}")
        return [(subject, p, iri(concept))]
    return [(subject, p, _literal(value, f.datatype))]


def subject_for(tenant_id: Any, m: EntityMap, row: dict[str, Any]) -> URIRef:
    return reference_iri(m.kind, row[m.key]) if m.scope == "reference" else entity_iri(tenant_id, m.kind, row[m.key])


def target_for(tenant_id: Any, kind: str, value: Any) -> URIRef:
    m = ENTITY_BY_KIND[kind]
    return reference_iri(kind, str(value)) if m.scope == "reference" else entity_iri(tenant_id, kind, value)


def entity_triples(tenant_id: Any, m: EntityMap, row: dict[str, Any]) -> list[tuple[URIRef, URIRef, Any]]:
    s = subject_for(tenant_id, m, row)
    out: list[tuple[URIRef, URIRef, Any]] = [(s, RDF.type, iri(m.cls)),
                                             (s, iri("core:identifier"), Literal(str(row[m.key])))]
    if m.scope == "tenant":
        out.append((s, iri("core:inTenant"), tenant_iri(tenant_id)))
    if m.assertion_kind:
        out.append((s, iri("core:assertionKind"), iri(m.assertion_kind)))
    for f in m.fields:
        out += field_triples(s, f, row.get(f.column))
    for column, prop, kind in m.links:
        if row[column] is not None:
            out.append((s, iri(prop), target_for(tenant_id, kind, row[column])))
    return out


def fetch(conn: Any, m: EntityMap | RelationMap, lim: int) -> list[dict[str, Any]]:
    """Run one mapping query on the caller's tenant connection with its constant parameters."""
    return rows(conn, m.sql, lim=lim, **dict(m.params))


def relation_triples(tenant_id: Any, r: RelationMap, row: dict[str, Any]) -> list[tuple[URIRef, URIRef, Any]]:
    s, o, p = target_for(tenant_id, r.src_kind, row["src"]), target_for(tenant_id, r.dst_kind, row["dst"]), iri(r.predicate)
    a = assertion_iri(tenant_id, s, p, o)
    out: list[tuple[URIRef, URIRef, Any]] = [
        (s, p, o), (a, RDF.type, iri("core:Assertion")), (a, RDF.subject, s), (a, RDF.predicate, p), (a, RDF.object, o),
        (a, iri("core:assertionKind"), iri(r.assertion_kind)), (a, iri("core:inTenant"), tenant_iri(tenant_id))]
    for column, prop, dt in (("confidence", "core:confidence", "decimal"), ("basis", "core:basis", "string"),
                             ("observed_at", "core:observedAt", "dateTime"), ("review_status", "core:reviewStatus", "string")):
        out += field_triples(a, Field(column, prop, dt), row.get(column))
    for f in r.qualifiers:
        out += field_triples(a, f, row.get(f.column))
    return out


def record_from_graph(g: Graph, m: EntityMap, subject: URIRef) -> dict[str, Any]:
    """The inverse of ``entity_triples`` for the mapped columns: what the graph says about one record,
    in the stored representation. Used to test that the mapping loses and invents nothing."""
    out: dict[str, Any] = {m.key: str(g.value(subject, iri("core:identifier")))}
    for f in m.fields:
        values = sorted(g.objects(subject, iri(f.prop)), key=str)
        if f.datatype == "strings":
            out[f.column] = [str(v) for v in values]
        elif not values:
            out[f.column] = None
        elif f.datatype == "concept":
            out[f.column] = {iri(c): stored for stored, c in f.concepts}[values[0]]
        else:
            out[f.column] = values[0].toPython()
    for column, prop, _ in m.links:
        target = g.value(subject, iri(prop))
        out[column] = None if target is None else str(target).rsplit(":", 1)[-1]
    return out


def describe() -> dict[str, Any]:
    """The mapping as data, for the API, the console and the mapping guide."""
    return {
        "version": MAPPING_VERSION,
        "instance_iri_patterns": {"tenant": f"{INSTANCE_BASE}{{tenant}}", "tenant_entity": f"{INSTANCE_BASE}{{tenant}}:{{kind}}:{{id}}",
                                  "reference_entity": f"{REFERENCE_BASE}{{kind}}:{{published identifier}}",
                                  "assertion": f"{INSTANCE_BASE}{{tenant}}:assertion:{{hash of subject, predicate, object}}"},
        "entities": [{"kind": m.kind, "class": m.cls, "table": m.table, "scope": m.scope, "assertion_kind": m.assertion_kind,
                      "note": m.note,
                      "fields": [{"column": f.column, "property": f.prop, "datatype": f.datatype,
                                  "concepts": dict(f.concepts) or None} for f in m.fields],
                      "links": [{"column": c, "property": p, "target": k} for c, p, k in m.links]} for m in ENTITIES],
        "relationships": [{"name": r.name, "predicate": r.predicate, "from": r.src_kind, "to": r.dst_kind, "table": r.table,
                           "assertion_kind": r.assertion_kind, "note": r.note,
                           "qualifiers": [{"column": f.column, "property": f.prop} for f in r.qualifiers]} for r in RELATIONS],
        "not_mapped": ["events", "action plans", "countermeasures", "draft obligation mappings",
                       "risk assessments", "agent runs"],
    }
