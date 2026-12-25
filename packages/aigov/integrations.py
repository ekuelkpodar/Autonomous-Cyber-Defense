"""Read-only integration contracts with fixture adapters, and an inert proposal export.

Nothing here connects to another system. A contract is this platform's PROPOSED shape for a file another system
could export; no sibling system's real format has been seen, so every contract is unconfirmed until its owner
agrees to it. An adapter validates one local document against a contract and returns what it accepted and what
it rejected, record by record. It stores nothing. Everything is off unless ``ACIP_INTEGRATIONS_ENABLED`` is set.

The proposal export goes the other way: one response plan as an inert document for a person to carry elsewhere.
It holds no credential, no endpoint and no instruction a machine could act on, and exporting changes nothing.
"""
import json
from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, Field, StringConstraints, ValidationError
from sqlalchemy import Connection

from packages.aigov.sectors import BY_ID as SECTORS
from packages.aigov.service import AiError
from packages.core.db import one, plain
from packages.core.hashing import sha256_json
from packages.domain.contracts import Strict

INTEGRATIONS_VERSION = "integration-contracts-2026.12.1"
MAX_RECORDS = 1000
Evidence = Literal["declared", "observed", "inferred", "simulated"]
Ref = str
# An https address on one line, of a length a record can keep.
# A host of letters, digits, dots and hyphens (or an IPv6 literal), an optional port, then visible ASCII. No "@" can
# come before the path, so an address with sign-in details in it is refused; a host outside ASCII is written in its
# ASCII form (xn--). This checks the shape only: a port above 65535 or an impossible IPv6 literal still passes, and
# nothing is ever fetched from the address.
Url = Annotated[str, StringConstraints(pattern=r"^https://([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?([/?#][!-~]*)?$",
                                       max_length=500)]


class _Rec(Strict):
    evidence_status: Evidence


class NetworkMeasure(_Rec):
    node_ref: Ref = Field(min_length=1, max_length=200)
    measure: Ref = Field(min_length=1, max_length=100)
    value: float
    unit: Literal["count", "ratio", "minutes"]
    method_version: Ref = Field(min_length=1, max_length=100)
    computed_at: AwareDatetime


class SectorIndicator(_Rec):
    sector_id: Ref = Field(min_length=1, max_length=100)
    indicator: Ref = Field(min_length=1, max_length=100)
    value: float
    unit: Literal["count", "ratio", "minutes", "percent"]
    as_of: AwareDatetime
    source_ref: Ref = Field(min_length=1, max_length=300)


class RegulatoryItem(_Rec):
    obligation_ref: Ref = Field(min_length=1, max_length=200)
    jurisdiction: Ref = Field(min_length=2, max_length=100)
    title: Ref = Field(min_length=1, max_length=300)
    source_url: Url
    source_version: Ref = Field(min_length=1, max_length=100)
    effective_from: date | None = None


class AiIncidentRef(_Rec):
    incident_ref: Ref = Field(min_length=1, max_length=200)
    title: Ref = Field(min_length=1, max_length=300)
    occurred_at: AwareDatetime | None = None
    categories: list[Annotated[str, StringConstraints(min_length=1, max_length=100)]] = Field(default=[], max_length=20)
    source_url: Url


class CloudResource(_Rec):
    provider: Literal["aws", "azure", "gcp", "other"]
    account_ref: Ref = Field(min_length=1, max_length=200)      # account, subscription or project: kept apart per provider
    region: Ref | None = Field(default=None, max_length=100)
    resource_type: Ref = Field(min_length=1, max_length=200)
    resource_ref: Ref = Field(min_length=1, max_length=500)
    as_of: AwareDatetime


CONTRACTS: dict[str, dict[str, Any]] = {
    "network-dynamics-measures": {
        "system": "Network Dynamics Engine", "version": "0.1", "record": NetworkMeasure, "key": ("node_ref", "measure", "method_version"),
        "missing": ["The engine's real export format and measure names", "whether its node identifiers are this platform's external ids"]},
    "ci-intelligence-indicators": {
        "system": "Critical Infrastructure Intelligence", "version": "0.1", "record": SectorIndicator, "key": ("sector_id", "indicator", "as_of"),
        "missing": ["Its sector identifiers (this platform's profile ids are assumed)", "its indicator vocabulary and units"]},
    "regulatory-graph-obligations": {
        "system": "Regulatory Intelligence Graph", "version": "0.1", "record": RegulatoryItem, "key": ("obligation_ref", "source_version"),
        "missing": ["Its identifier scheme and how it versions a source", "licence of any text it carries (titles only are accepted here)"]},
    "ai-incident-references": {
        "system": "AI incident tracker", "version": "0.1", "record": AiIncidentRef, "key": ("incident_ref",),
        "missing": ["Its category vocabulary", "whether its records are public or tenant-specific"]},
    "cloud-ontology-resources": {
        "system": "Cloud ontology", "version": "0.1", "record": CloudResource, "key": ("provider", "account_ref", "resource_ref"),
        "missing": ["Its resource type names per provider", "how it represents ownership and regions"]},
}


class Envelope(Strict):
    contract: str
    contract_version: str = Field(pattern=r"^\d+\.\d+$")
    source_system: str = Field(min_length=1, max_length=100)
    tenant_ref: str = Field(min_length=1, max_length=100)
    generated_at: AwareDatetime
    data_label: Literal["synthetic", "imported"]
    records: list[dict[str, Any]] = Field(max_length=MAX_RECORDS)


def catalog(enabled: bool) -> dict[str, Any]:
    return {"version": INTEGRATIONS_VERSION, "enabled": enabled,
            "note": "Proposed contracts for files another system could export. No such system has been connected or seen; "
                    "each contract is unconfirmed. An adapter validates a local document and stores nothing.",
            "version_rule": "A document is read when its major version equals the contract's; otherwise it is refused whole.",
            "contracts": [{"id": k, "system": c["system"], "version": c["version"], "status": "proposed, unconfirmed by the other system",
                           "direction": "inbound, read-only", "record_key": list(c["key"]),
                           "record_fields": c["record"].model_json_schema()["properties"], "missing_information": c["missing"]}
                          for k, c in CONTRACTS.items()],
            "exports": [{"id": "aegis-t2a-proposal", "system": "AEGIS-T2A", "version": PROPOSAL_VERSION, "direction": "outbound document, inert",
                         "status": "proposed, unconfirmed by the other system",
                         "missing_information": ["Whether AEGIS-T2A accepts a document at all, and in what shape",
                                                 "its identifiers for assets and action types"]}]}


def read(document: dict[str, Any], tenant_slug: str) -> dict[str, Any]:
    """Validate one document. A wrong tenant, contract or major version refuses the whole document."""
    try:
        env = Envelope.model_validate(document)
    except ValidationError as e:
        raise AiError(422, "invalid_envelope", "; ".join(f"{'.'.join(str(p) for p in x['loc'])}: {x['msg']}" for x in e.errors()[:5])) from None
    contract = CONTRACTS.get(env.contract)
    if contract is None:
        raise AiError(422, "unknown_contract", "Contracts: " + ", ".join(sorted(CONTRACTS)) + ".")
    if env.contract_version.split(".")[0] != contract["version"].split(".")[0]:
        raise AiError(422, "unsupported_version", f"This build reads {env.contract} {contract['version']}; the document says {env.contract_version}.")
    if env.tenant_ref != tenant_slug:
        raise AiError(422, "tenant_mismatch", "The document names another tenant. Nothing was read.")
    accepted, rejected, seen = [], [], set()
    for i, raw in enumerate(env.records):
        try:
            rec = contract["record"].model_validate(raw)
        except ValidationError as e:
            x = e.errors()[0]
            rejected.append({"index": i, "reason": f"{'.'.join(str(p) for p in x['loc'])}: {x['msg']}"})
            continue
        # A time is compared as an instant: the same moment written with another offset is the same key.
        key = tuple(v.astimezone(UTC).isoformat() if isinstance(v, datetime) else str(v) for v in (getattr(rec, k) for k in contract["key"]))
        if isinstance(rec, SectorIndicator) and rec.sector_id not in SECTORS:
            rejected.append({"index": i, "reason": "sector_id: not one of this platform's sector profiles"})
        elif key in seen:
            rejected.append({"index": i, "reason": "duplicate key " + json.dumps(list(key))})
        else:
            seen.add(key)
            accepted.append({"key": list(key), **plain(rec.model_dump(mode="json"))})
    return {"contract": env.contract, "contract_version": contract["version"], "document_version": env.contract_version,
            "source_system": env.source_system, "data_label": env.data_label, "generated_at": env.generated_at.isoformat(),
            "received": len(env.records), "accepted": accepted, "rejected": rejected, "stored": 0,
            "note": "Validated only. Nothing was stored, and an accepted record keeps the evidence status its source gave it."}


PROPOSAL_VERSION = "0.2"       # 0.2: no token or dispatch slot; "reviewed" means a person's recorded review of this content


class Proposal(Strict):
    """The whole export. There is deliberately no field for a credential, a token, an endpoint or a command, not even
    an empty one: a slot that is always empty still tells a reader where one would go."""
    contract: Literal["aegis-t2a-proposal"] = "aegis-t2a-proposal"
    contract_version: str = PROPOSAL_VERSION
    inert: Literal[True] = True
    tenant_ref: str
    plan_id: str
    plan_state: str
    action_type: str
    target_asset_refs: list[str]
    rationale_sha256: str
    policy_version: str | None
    policy_allowed: bool | None
    simulation: Literal["simulated", "not_simulated"]
    review: Literal["reviewed", "not_reviewed"]
    content_sha256: str
    notice: str


def export_proposal(conn: Connection, tenant_slug: str, plan_id: str) -> dict[str, Any]:
    """One plan as an inert document. Read-only: the plan, its state and its review are not touched."""
    try:
        UUID(str(plan_id))
    except ValueError:
        raise AiError(404, "not_found", "Plan not found.") from None
    # "Reviewed" means that a person's review of the plan as it stands (the digest it has now) was accepted and decided
    # it, either way. A plan that was only simulated carries a digest too, waiting for its review; that is not a review.
    # Neither is an attempt that was refused (the author's own, a wrong role, an expired plan): plan_reviews keeps a row
    # for each of those as well, with the digest the caller sent.
    p = one(conn, """SELECT p.id, p.state, p.action_type, p.rationale, p.policy_version, p.policy_decision, p.simulation_summary,
                            EXISTS (SELECT 1 FROM plan_reviews r WHERE r.plan_id = p.id AND r.digest = p.approval_digest
                                    AND r.outcome IN ('approved', 'rejected')) AS reviewed,
                            (SELECT coalesce(jsonb_agg(a.external_id ORDER BY a.external_id), '[]'::jsonb) FROM assets a
                             WHERE a.id::text IN (SELECT jsonb_array_elements_text(p.target_asset_ids))) AS targets
                     FROM action_plans p WHERE p.id = CAST(:i AS uuid)""", i=str(plan_id))
    if p is None:
        raise AiError(404, "not_found", "Plan not found.")
    simulated = bool(p["simulation_summary"])
    # The digest covers the contract and its version: the same plan under another version is another document.
    body = {"contract": "aegis-t2a-proposal", "contract_version": PROPOSAL_VERSION, "tenant_ref": tenant_slug,
            "plan_id": str(p["id"]), "plan_state": p["state"], "action_type": p["action_type"],
            "target_asset_refs": list(p["targets"]), "rationale_sha256": sha256_json(p["rationale"]),
            "policy_version": p["policy_version"], "policy_allowed": (p["policy_decision"] or {}).get("allowed"),
            "simulation": "simulated" if simulated else "not_simulated",
            "review": "reviewed" if p["reviewed"] else "not_reviewed"}
    notice = ("A record of a proposal that was simulated inside this platform. " if simulated else
              "A record of a proposal drafted inside this platform. It was not simulated. ")
    notice += ("A person's review of it is on record; that is a review of the proposal and its simulation only, whatever it decided. "
               if p["reviewed"] else "No accepted review of it is on record. ")
    return Proposal(**body, content_sha256=sha256_json(body),
                    notice=notice + "It authorizes nothing, carries no credential and is not sent anywhere by this platform."
                    ).model_dump()
