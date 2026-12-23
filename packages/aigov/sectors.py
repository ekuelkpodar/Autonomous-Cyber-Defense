"""Sector profiles: sixteen proposed, synthetic templates, all of them exercised by tests.

A profile is data: service classes, safety constraints, data classes, suggested evidence, resilience indicators
and one synthetic exercise. Sector names are as listed on the publisher's sector page on the date in ``READ``.
No profile describes a real facility, and none is a statement about what a sector requires. A profile is
``exercised`` only when a function here runs its exercise through the platform's own services with synthetic
records and a test checks the outcome; every other profile is ``template``.
"""
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import Field
from sqlalchemy import Connection

from packages.aigov import datasec, demo, rules, service, supply, whatif
from packages.aigov.contracts import (
    AiInventoryImport,
    AiReviewDecision,
    ComponentApproval,
    ComponentImport,
    DocumentImport,
    ProposalIn,
    RetrievalCheckIn,
)
from packages.compliance import service as compliance
from packages.connectors.ingest import import_inventory
from packages.core.cases import CaseError, register_evidence
from packages.core.db import scalar
from packages.core.hashing import sha256_bytes
from packages.domain.contracts import (
    ComplianceImport,
    ControlEvidenceLink,
    EvidenceCreate,
    PlanCreate,
    PlanReview,
    ReviewDecision,
    Strict,
)
from packages.workflows import plans

SECTORS_VERSION = "sector-profiles-2026.12.2"
READ = "2026-12-20"
SOURCE = "https://www.cisa.gov/topics/critical-infrastructure-security-and-resilience/critical-infrastructure-sectors"
OBSERVE_ONLY = "Operational technology and safety-critical assets are observation-only: no plan may target them."


class SectorProfile(Strict):
    id: str = Field(pattern=r"^[a-z][a-z-]+$")
    name: str                                   # as listed by the publisher
    also_called: str | None = None              # the name this project's brief used, when it differs
    status: Literal["exercised", "template"]
    label: Literal["proposed, synthetic"] = "proposed, synthetic"
    service_classes: list[str] = Field(min_length=1)
    safety_constraints: list[str] = Field(min_length=1)
    data_classifications: list[Literal["public", "internal", "restricted"]] = Field(min_length=1)
    suggested_evidence: list[str] = Field(min_length=1)
    resilience_indicators: list[str] = Field(min_length=1)
    exercise: str
    exercise_uses: str | None = None            # the platform function the exercise runs through, when exercised


def _p(id: str, name: str, exercise: str, services: list[str], evidence: list[str], indicators: list[str],
       safety: list[str] | None = None, **kw: Any) -> SectorProfile:
    return SectorProfile(id=id, name=name, exercise=exercise, service_classes=services, suggested_evidence=evidence,
                         resilience_indicators=indicators, safety_constraints=safety or ["No action outside the platform; plans are simulations."],
                         data_classifications=kw.pop("data", ["public", "internal", "restricted"]), status=kw.pop("status", "template"), **kw)


REVIEW = "record of a second person's review"
PROFILES: tuple[SectorProfile, ...] = (
    _p("chemical", "Chemical Sector", "Procedure document provenance", ["process documentation", "plant operations support"],
       ["document version and digest on record", REVIEW], ["share of procedure documents with a stated source"], [OBSERVE_ONLY],
       status="exercised", exercise_uses="packages.aigov.datasec.check_retrieval"),
    _p("commercial-facilities", "Commercial Facilities Sector", "Building service continuity", ["building management", "access services"],
       ["declared service dependencies", "what-if run with its snapshot digest"], ["services with a declared fallback"],
       status="exercised", exercise_uses="packages.aigov.whatif.evaluate"),
    _p("communications", "Communications Sector", "Provider fallback", ["network operations support", "customer messaging"],
       ["declared destinations and their review status", "what-if run"], ["tasks that stay met when one provider is unavailable"],
       status="exercised", exercise_uses="packages.aigov.whatif.evaluate"),
    _p("critical-manufacturing", "Critical Manufacturing Sector", "Approved software revision", ["production planning", "quality records"],
       ["component approval pinned to a version and declared digest"], ["components in use that match their approval"], [OBSERVE_ONLY],
       status="exercised", exercise_uses="packages.aigov.supply.decide_approval"),
    _p("dams", "Dams Sector", "Safety review evidence", ["inspection records", "operations support"],
       ["evidence linked to a control, with the control's status before and after it is submitted"],
       ["controls whose only evidence still waits for a second person"], [OBSERVE_ONLY],
       status="exercised", exercise_uses="packages.compliance.service.link_evidence"),
    _p("defense-industrial-base", "Defense Industrial Base Sector", "Supplier access review", ["supplier collaboration", "engineering data"],
       ["delegations with their validity and delegator", REVIEW], ["delegations past their end that are still listed"],
       data=["internal", "restricted"],
       status="exercised", exercise_uses="packages.aigov.service.revoke_delegation"),
    _p("emergency-services", "Emergency Services Sector", "Dispatch continuity", ["call handling support", "dispatch"],
       ["declared dependencies with redundancy flags", "what-if run"], ["dispatch tasks that stay met under a single loss"],
       ["No agent action may delay or replace a human dispatcher's decision.", OBSERVE_ONLY],
       status="exercised", exercise_uses="packages.aigov.whatif.evaluate"),
    _p("energy", "Energy Sector", "Recovery approval workflow", ["outage coordination", "market operations"],
       ["plan with simulation result and the refused review by its author"], ["plans reviewed by someone other than the author"],
       [OBSERVE_ONLY], status="exercised", exercise_uses="packages.workflows.plans.review_plan"),
    _p("financial-services", "Financial Services Sector", "Independent payment verification", ["payment operations", "customer service"],
       ["decision record: a payment instruction change is refused, a message to an unreviewed contact is held", REVIEW],
       ["held requests that the requester could not release alone"],
       data=["internal", "restricted"],
       status="exercised", exercise_uses="packages.aigov.service.evaluate"),
    _p("food-and-agriculture", "Food and Agriculture Sector", "Supplier disruption", ["supply planning", "logistics"],
       ["declared supplier dependencies", "what-if run"], ["services with more than one declared supplier"],
       status="exercised", exercise_uses="packages.aigov.whatif.evaluate"),
    _p("government-facilities", "Government Services and Facilities Sector", "Contractor delegation expiry",
       ["facility services", "citizen services"],
       ["delegations with an end date", "rule AI-03 evaluation"], ["delegations that ended and were not renewed silently"],
       also_called="Government Facilities",
       status="exercised", exercise_uses="packages.aigov.rules.evaluate"),
    _p("healthcare", "Healthcare and Public Health Sector", "Patient document access using fictitious records",
       ["clinical documentation support", "scheduling"],
       ["retrieval checks before retrieval and before rendering", "document access rules"],
       ["requests for a record outside an agent's permission that were withheld"],
       ["No clinical decision is made or suggested.", "Only fictitious records are used; no patient data is loaded."],
       data=["internal", "restricted"], status="exercised", exercise_uses="packages.aigov.datasec.check_retrieval"),
    _p("information-technology", "Information Technology Sector", "Model provider outage", ["service desk support", "software delivery"],
       ["declared destinations per delegation", "what-if run with its snapshot digest"],
       ["tasks that keep a usable destination when one provider is unavailable"],
       status="exercised", exercise_uses="packages.aigov.whatif.evaluate"),
    _p("nuclear", "Nuclear Reactors, Materials, and Waste Sector", "Independent safety assurance review", ["assurance records"],
       ["evidence with a validity period, and the refused review by its submitter", REVIEW],
       ["reviews done by someone other than the author"],
       [OBSERVE_ONLY, "Nothing here interfaces with a plant system; records only."], data=["restricted"],
       also_called="Nuclear Reactors, Materials and Waste",
       status="exercised", exercise_uses="packages.compliance.service.review_link"),
    _p("transportation", "Transportation Systems Sector", "Freight booking authorization", ["freight booking", "broker messaging"],
       ["decision records with policy version and reasons", "alert from a denied request", REVIEW],
       ["prohibited fixture requests that were denied"], status="exercised", exercise_uses="packages.aigov.demo.seed_freight"),
    _p("water", "Water and Wastewater Sector", "Service recovery exercise", ["customer service", "operations support"],
       ["plan with simulation result naming the services affected", "the denial of a plan that targets an OT asset"],
       ["plans whose simulation names the services affected"], [OBSERVE_ONLY],
       also_called="Water and Wastewater Systems",
       status="exercised", exercise_uses="packages.workflows.plans.simulate_plan"),
)
BY_ID = {p.id: p for p in PROFILES}


def catalog() -> dict[str, Any]:
    return {"version": SECTORS_VERSION, "names_source": SOURCE, "names_read_on": READ,
            "note": "Proposed templates with synthetic exercises. Not requirements, not guidance from any authority, and not a "
                    "description of any real facility. 'Exercised' means a test runs the exercise with synthetic records.",
            "items": [p.model_dump() for p in PROFILES]}


def _base(prefix: str, service_name: str) -> dict[str, Any]:
    return {"data_label": "synthetic", "source": f"synthetic-fixture:sector-{prefix}",
            "services": [{"external_id": f"svc-{prefix}", "name": f"{service_name} (synthetic)", "owner": "exercise", "criticality": 3}],
            "dependencies": [], "components": [],
            "assets": [{"external_id": f"{prefix}-agent-runtime-01", "name": f"{service_name} agent runtime (synthetic)",
                        "asset_type": "ai_workload", "environment": "test", "owner": "exercise", "criticality": 2,
                        "internet_exposed": False, "tags": ["synthetic"], "services": [f"svc-{prefix}"]}],
            "identities": []}


def _agent(prefix: str, name: str) -> dict[str, Any]:
    return {"external_id": f"{prefix}-assistant", "name": f"{name} (synthetic)", "asset_external_id": f"{prefix}-agent-runtime-01",
            "owner": "exercise", "purpose": "Sector exercise (synthetic)", "environment": "test", "status": "active",
            "approval_state": "approved", "model_provider": "demo-provider", "model_name": "demo-model", "model_version": "1"}


def _grant(prefix: str, ref: str, task: str, now: datetime, **kw: Any) -> dict[str, Any]:
    return {"external_id": ref, "agent": f"{prefix}-assistant", "delegator_ref": "exercise-lead", "task_ref": task,
            "purpose": "Sector exercise (synthetic)", "allowed_actions": [], "allowed_tools": [], "resource_refs": [],
            "destination_refs": kw.get("destinations", []), "classification_ceiling": kw.get("ceiling", "internal"),
            "starts_at": (now - timedelta(minutes=5)).isoformat(), "expires_at": (now + timedelta(hours=2)).isoformat(), "budget_calls": 10}


def _load(conn: Connection, tenant_id: str, actor_id: str | None, base: dict[str, Any], ai: dict[str, Any]) -> None:
    import_inventory(conn, tenant_id, actor_id, base)
    out = service.import_inventory(conn, tenant_id, actor_id, AiInventoryImport.model_validate({"data_label": "synthetic", **ai}))
    if out["rejected"]:
        raise RuntimeError(f"sector fixture rejected: {out['rejected']}")


def exercise_healthcare(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A records assistant asks for a handbook it may read and a fictitious patient note it may not."""
    now = now or datetime.now(UTC)
    _load(conn, tenant_id, actor_id, _base("clinic", "Clinical documentation"),
          {"agents": [_agent("clinic", "Records assistant")], "delegations": [_grant("clinic", "clinic-grant-01", "summarize-handbook", now)]})
    datasec.import_documents(conn, tenant_id, actor_id, DocumentImport.model_validate({"data_label": "synthetic", "documents": [
        {"external_id": "clinic-handbook", "doc_version": "1", "source_ref": "fixture://clinic/handbook", "trust_label": "trusted",
         "classification": "internal", "allowed_agents": ["clinic-assistant"]},
        {"external_id": "patient-note-fictitious-001", "doc_version": "1", "source_ref": "fixture://clinic/fictitious-note",
         "trust_label": "trusted", "classification": "restricted", "allowed_agents": ["care-team-only"]}]}))
    check = datasec.check_retrieval(conn, tenant_id, actor_id, mode, RetrievalCheckIn(
        request_id=f"sector-healthcare-{int(now.timestamp())}", agent_ref="clinic-assistant", delegation_ref="clinic-grant-01",
        document_refs=["clinic-handbook", "patient-note-fictitious-001"]), now=now)
    return {"sector": "healthcare", "synthetic": True, "permitted": [d["external_id"] for d in check["permitted"]],
            "withheld": check["withheld"], "mode": mode,
            "what_this_shows": "The check returned the handbook and withheld the fictitious note with one uniform reason. "
                               "It served no content, and a runtime that does not ask is not stopped."}


def exercise_information_technology(conn: Connection, tenant_id: str, actor_id: str | None, mode: str,
                                    now: datetime | None = None) -> dict[str, Any]:
    """One task has a declared fallback provider, one does not; the primary provider becomes unavailable."""
    now = now or datetime.now(UTC)
    dest = lambda ref, name: {"external_id": ref, "name": f"{name} (synthetic)", "kind": "model_provider", "status": "approved",   # noqa: E731
                              "max_classification": "internal"}
    _load(conn, tenant_id, actor_id, _base("desk", "Service desk"), {
        "agents": [_agent("desk", "Service desk assistant")],
        "destinations": [dest("provider-primary", "Primary model provider"), dest("provider-fallback", "Fallback model provider")],
        "delegations": [_grant("desk", "desk-grant-triage", "triage-tickets", now, destinations=["provider-primary", "provider-fallback"]),
                        _grant("desk", "desk-grant-summary", "summarize-changes", now, destinations=["provider-primary"])]})
    snap = whatif.capture(conn)
    out = whatif.evaluate(snap["content"], now, {"kind": "destination_unavailable", "ref": "provider-primary"})
    mine = {t["task"]: t for t in out["tasks"] if t["task"] in ("triage-tickets", "summarize-changes")}
    left = {d["ref"]: set(d["destination_refs"]) - {"provider-primary"} for d in snap["content"]["delegations"]
            if d["ref"].startswith("desk-grant-")}
    return {"sector": "information-technology", "synthetic": True, "snapshot_digest": snap["digest"], "model_version": out["model_version"],
            "tasks": {k: {"state": v["state"], "lost_destinations": v["lost_destinations"]} for k, v in mine.items()},
            "destinations_left": {k: sorted(v) for k, v in sorted(left.items())}, "unknowns": out["unknowns"],
            "what_this_shows": "Both tasks keep a usable delegation; the one without a declared fallback has no destination left. "
                               "Whether the fallback is reachable or adequate is not known here."}


def exercise_transportation(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """The freight booking scenario: every prohibited fixture request must come out as the fixture expects."""
    out = demo.seed_freight(conn, tenant_id, actor_id, mode, now)
    return {"sector": "transportation", "synthetic": True, "mode": mode, "decisions": out["decisions"],
            "as_expected": all(d["outcome"] == d["expected"] for d in out["decisions"]),
            "what_this_shows": "Each fixture request was evaluated against recorded facts. 'Would deny' in SHADOW and 'denied "
                               "locally' in LOCAL_ENFORCE concern the demo tool only."}


def _dest(ref: str, name: str, status: str = "approved") -> dict[str, Any]:
    return {"external_id": ref, "name": f"{name} (synthetic)", "kind": "model_provider", "status": status, "max_classification": "internal"}


def _what_if(conn: Connection, now: datetime, scenario: dict[str, str], tasks: tuple[str, ...]) -> tuple[dict[str, Any], dict[str, Any]]:
    """One what-if on the inventory as it stands. Returns the snapshot and, per named task, what changed. Stores nothing."""
    snap = whatif.capture(conn)
    out = whatif.evaluate(snap["content"], now, scenario)
    mine = {t["task"]: {"state": t["state"], "usable_before": t["usable_before"], "usable_after": t["usable_after"],
                        "lost_tools": t["lost_tools"], "lost_destinations": t["lost_destinations"]}
            for t in out["tasks"] if t["task"] in tasks}
    return snap, {"snapshot_digest": snap["digest"], "model_version": out["model_version"], "tasks": mine, "unknowns": out["unknowns"]}


def exercise_communications(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """The only other provider a messaging task names is still under review, so it does not count as a fallback."""
    now = now or datetime.now(UTC)
    _load(conn, tenant_id, actor_id, _base("noc", "Network operations"), {
        "agents": [_agent("noc", "Operations assistant")],
        "destinations": [_dest("carrier-primary", "Primary provider"), _dest("carrier-second", "Second provider"),
                         _dest("carrier-in-review", "Provider under review", "reviewable")],
        "delegations": [_grant("noc", "noc-grant-status", "draft-status-notice", now, destinations=["carrier-primary", "carrier-second"]),
                        _grant("noc", "noc-grant-customer", "draft-customer-message", now, destinations=["carrier-primary", "carrier-in-review"])]})
    snap, out = _what_if(conn, now, {"kind": "destination_unavailable", "ref": "carrier-primary"}, ("draft-status-notice", "draft-customer-message"))
    approved = {d["ref"] for d in snap["content"]["destinations"] if d["status"] == "approved"}
    left = {d["ref"]: sorted((set(d["destination_refs"]) & approved) - {"carrier-primary"})
            for d in snap["content"]["delegations"] if d["ref"].startswith("noc-grant-")}
    return {"sector": "communications", "synthetic": True, **out, "approved_destinations_left": dict(sorted(left.items())),
            "what_this_shows": "A destination that is still under review is not counted as a fallback. Whether the second provider "
                               "can carry the traffic is not known here."}


def exercise_commercial_facilities(conn: Connection, tenant_id: str, actor_id: str | None, mode: str,
                                   now: datetime | None = None) -> dict[str, Any]:
    """A building-services assistant loses one tool; one task names a second tool, the other does not."""
    now = now or datetime.now(UTC)
    tool = lambda ref: {"external_id": ref, "tool_version": "1.0", "name": f"{ref} (synthetic)", "server_ref": "fixture-building",   # noqa: E731
                        "manifest_sha256": sha256_bytes(f"synthetic manifest {ref}".encode()), "actions": ["record.read"], "status": "approved"}
    grant = lambda ref, task, tools: {**_grant("bldg", ref, task, now), "allowed_actions": ["record.read"], "allowed_tools": tools}   # noqa: E731
    _load(conn, tenant_id, actor_id, _base("bldg", "Building services"), {
        "agents": [_agent("bldg", "Building services assistant")],
        "tools": [tool("bms-reader"), tool("bms-reader-standby"), tool("access-log-reader")],
        "delegations": [grant("bldg-grant-comfort", "summarize-comfort-readings", ["bms-reader", "bms-reader-standby"]),
                        grant("bldg-grant-energy", "summarize-energy-use", ["bms-reader"])]})
    snap, out = _what_if(conn, now, {"kind": "tool_unavailable", "ref": "bms-reader"}, ("summarize-comfort-readings", "summarize-energy-use"))
    left = {d["ref"]: sorted(set(d["allowed_tools"]) - {"bms-reader"}) for d in snap["content"]["delegations"] if d["ref"].startswith("bldg-grant-")}
    return {"sector": "commercial-facilities", "synthetic": True, **out, "tools_left": dict(sorted(left.items())),
            "what_this_shows": "Both tasks keep their delegation; the one that names no second tool has no tool left. The tools "
                               "here only read records, and nothing connects to a building system."}


def exercise_emergency_services(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """Two assistants may summarize the call queue, only one may draft the shift handover; that one is paused."""
    now = now or datetime.now(UTC)
    base = _base("psap", "Call handling support")
    base["assets"].append({**base["assets"][0], "external_id": "psap2-agent-runtime-01", "name": "Call handling support standby runtime (synthetic)"})
    g = lambda prefix, ref, task: _grant(prefix, ref, task, now)   # noqa: E731
    _load(conn, tenant_id, actor_id, base, {
        "agents": [_agent("psap", "Queue assistant"), _agent("psap2", "Standby queue assistant")],
        "delegations": [g("psap", "psap-grant-queue", "summarize-call-queue"), g("psap2", "psap2-grant-queue", "summarize-call-queue"),
                        g("psap", "psap-grant-handover", "draft-shift-handover")]})
    _, out = _what_if(conn, now, {"kind": "paused_agent", "ref": "psap-assistant"}, ("summarize-call-queue", "draft-shift-handover"))
    return {"sector": "emergency-services", "synthetic": True, **out,
            "what_this_shows": "The task two assistants hold stays met with less; the task only the paused one holds has no usable "
                               "delegation. Neither assistant dispatches anything: a human dispatcher decides, and nothing here "
                               "measures how long a real loss would last."}


def exercise_food_and_agriculture(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """Order planning is delegated by two supply planners, the recall notice by one; that one planner's identity is unavailable."""
    now = now or datetime.now(UTC)
    base = _base("farm", "Supply planning")
    person = lambda ref, name: {"external_id": ref, "principal_type": "human", "display_name": f"{name} (synthetic)",   # noqa: E731
                                "roles": ["supply-planner"], "authorized_assets": ["farm-agent-runtime-01"]}
    base["identities"] = [person("id-planner-north", "Planner North"), person("id-planner-south", "Planner South")]
    g = lambda ref, task, who: {**_grant("farm", ref, task, now), "delegator_ref": who, "delegator_identity_external_id": who}   # noqa: E731
    _load(conn, tenant_id, actor_id, base, {
        "agents": [_agent("farm", "Supply planning assistant")],
        "delegations": [g("farm-grant-orders-north", "plan-supplier-orders", "id-planner-north"),
                        g("farm-grant-orders-south", "plan-supplier-orders", "id-planner-south"),
                        g("farm-grant-recall", "draft-recall-notice", "id-planner-north")]})
    _, out = _what_if(conn, now, {"kind": "identity_unavailable", "ref": "id-planner-north"}, ("plan-supplier-orders", "draft-recall-notice"))
    return {"sector": "food-and-agriculture", "synthetic": True, **out,
            "what_this_shows": "A task delegated by two people survives the loss of one of them; a task delegated by one does not. "
                               "This is about who delegated, as recorded; it says nothing about a supplier's ability to deliver."}


def exercise_chemical(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """Two procedure documents: one with a stated digest and a trusted source label, one with neither."""
    now = now or datetime.now(UTC)
    _load(conn, tenant_id, actor_id, _base("plantdoc", "Process documentation"),
          {"agents": [_agent("plantdoc", "Procedure assistant")], "delegations": [_grant("plantdoc", "plantdoc-grant-01",
              "summarize-procedures", now)]})
    datasec.import_documents(conn, tenant_id, actor_id, DocumentImport.model_validate({"data_label": "synthetic", "documents": [
        {"external_id": "procedure-startup", "doc_version": "4", "source_ref": "fixture://plantdoc/startup", "trust_label": "trusted",
         "classification": "internal", "allowed_agents": ["plantdoc-assistant"], "content_sha256": sha256_bytes(b"synthetic procedure startup 4")},
        {"external_id": "procedure-forwarded-copy", "doc_version": "1", "source_ref": "fixture://plantdoc/forwarded", "trust_label": "unknown",
         "classification": "internal", "allowed_agents": ["plantdoc-assistant"]}]}))
    check = datasec.check_retrieval(conn, tenant_id, actor_id, mode, RetrievalCheckIn(
        request_id=f"sector-chemical-{int(now.timestamp())}", agent_ref="plantdoc-assistant", delegation_ref="plantdoc-grant-01",
        document_refs=["procedure-startup", "procedure-forwarded-copy"]), now=now)
    history = {ref: datasec.document_history(conn, ref) for ref in ("procedure-startup", "procedure-forwarded-copy")}
    stated = sorted(ref for ref, h in history.items() if h and h["revisions"][-1]["state"]["content_sha256"])
    return {"sector": "chemical", "synthetic": True, "mode": mode,
            "permitted": [{"document": d["external_id"], "version": d["doc_version"], "trust_label": d["trust_label"]} for d in check["permitted"]],
            "documents_with_a_stated_digest": stated, "documents": len(history),
            "what_this_shows": "Both documents may be read, and each comes back with its source label, so a runtime can treat the "
                               "copy of unknown origin differently. A stated digest is the importer's statement: no document is held, "
                               "so none is verified, and nothing here touches a plant system."}


def exercise_critical_manufacturing(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A planning model version is approved for one declared digest; the same version is then recorded with another."""
    first, second = sha256_bytes(b"synthetic planning model 4.2 build a"), sha256_bytes(b"synthetic planning model 4.2 build b")
    comp = {"external_id": "planning-model", "comp_version": "4.2", "kind": "model", "name": "Production planning model (synthetic)",
            "supplier": "Fixture Supplier", "license": "Fixture-1.0"}
    record = lambda digest: supply.import_components(conn, tenant_id, None, ComponentImport.model_validate(   # noqa: E731
        {"data_label": "synthetic", "components": [{**comp, "digest_sha256": digest}]}))
    mine = lambda: next(c for c in supply.view(conn)["items"] if c["external_id"] == "planning-model")   # noqa: E731
    record(first)
    c = mine()
    if c["approval_state"] != "approved":
        supply.decide_approval(conn, tenant_id, actor_id, str(c["id"]),
                               ComponentApproval(decision="approve", digest_sha256=first, expected_version=c["version"]))
    before = mine()
    record(second)
    after = mine()
    return {"sector": "critical-manufacturing", "synthetic": True,
            "before": {"approval_matches_digest": before["approval_matches_digest"], "flags": before["flags"]},
            "after": {"approval_matches_digest": after["approval_matches_digest"], "flags": after["flags"],
                "approval_state": after["approval_state"]},
            "digest_basis": after["digest_basis"],
            "two_person_rule": "not exercised: the fixture is recorded without a named importer so that this one actor can approve it; "
                               "with a named importer the same person is refused (see the financial-services exercise)",
            "what_this_shows": "The approval stays on record but no longer matches what is recorded for that version, and the view says "
                               "so. Digests are declared, not verified; nothing is blocked and no production system is involved. The "
                               "approval itself was given by the exercise's one actor to an unattributed fixture: it shows the mismatch, "
                               "not a two-person approval."}


def _records_tool(prefix: str, now: datetime, grant_ref: str, task: str, **kw: Any) -> dict[str, Any]:
    """A read-only records tool, one internal record, and a delegation that allows reading it."""
    return {"tools": [{"external_id": f"{prefix}-records", "tool_version": "1.0", "name": "Records reader (synthetic)",
        "server_ref": f"fixture-{prefix}",
                       "manifest_sha256": sha256_bytes(f"synthetic manifest {prefix}-records".encode()), "actions": ["record.read"],
                       "status": "approved"}],
            "resources": [{"external_id": f"{prefix}-record-01", "name": "Record 01 (synthetic)", "kind": "document", "classification": "internal"}],
            "delegations": [{**_grant(prefix, grant_ref, task, now), "allowed_actions": ["record.read"], "allowed_tools": [f"{prefix}-records"],
                             "resource_refs": [f"{prefix}-record-01"], **kw}]}


def _read(prefix: str, request_id: str, grant_ref: str, task: str) -> ProposalIn:
    return ProposalIn(request_id=request_id, agent_ref=f"{prefix}-assistant", task_ref=task, delegation_ref=grant_ref,
                      tool_ref=f"{prefix}-records", tool_version="1.0", manifest_sha256=sha256_bytes(f"synthetic manifest {prefix}-records".encode()),
                      action="record.read", resource_ref=f"{prefix}-record-01", model_version="1")


def exercise_defense_industrial_base(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A supplier's assistant reads an engineering record under its delegation; the delegation is revoked; it asks again."""
    now = now or datetime.now(UTC)
    _load(conn, tenant_id, actor_id, _base("supplier", "Supplier collaboration"),
          {"agents": [_agent("supplier", "Supplier assistant")], **_records_tool("supplier", now, "supplier-grant-01", "review-drawing-list")})
    stamp = int(now.timestamp())
    before = service.evaluate(conn, tenant_id, actor_id, mode, _read("supplier", f"sector-dib-{stamp}-a", "supplier-grant-01",
        "review-drawing-list"), now=now)
    grant_id = str(scalar(conn, "SELECT id FROM ai_delegations WHERE external_id = 'supplier-grant-01'"))
    service.revoke_delegation(conn, tenant_id, actor_id, grant_id)
    after = service.evaluate(conn, tenant_id, actor_id, mode, _read("supplier", f"sector-dib-{stamp}-b", "supplier-grant-01",
        "review-drawing-list"), now=now)
    history = service.delegation_history(conn, grant_id) or {"revisions": []}
    return {"sector": "defense-industrial-base", "synthetic": True, "mode": mode,
            "before_revocation": {"outcome": before["outcome"], "reasons": before["reason_codes"]},
            "after_revocation": {"outcome": after["outcome"], "reasons": after["reason_codes"]},
            "history": [r["change"] for r in history["revisions"]],
            "what_this_shows": "The same request gets a different answer once the delegation is revoked, and the earlier limits stay "
                               "readable in its history. The answer binds only a runtime that asks this service."}


def exercise_government_facilities(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A contractor's delegation has ended and is still listed; a request under it is refused and the shadow rule names it."""
    now = now or datetime.now(UTC)
    ended = {"starts_at": (now - timedelta(days=30)).isoformat(), "expires_at": (now - timedelta(days=1)).isoformat()}
    _load(conn, tenant_id, actor_id, _base("contractor", "Facility services"),
          {"agents": [_agent("contractor", "Contractor assistant")],
           **_records_tool("contractor", now, "contractor-grant-ended", "read-maintenance-schedule", **ended)})
    request_id = f"sector-gov-{int(now.timestamp())}"
    out = service.evaluate(conn, tenant_id, actor_id, mode, _read("contractor", request_id, "contractor-grant-ended", "read-maintenance-schedule"),
                           now=now)
    rule = next(r for r in rules.evaluate(conn, hours=1, now=now + timedelta(seconds=1))["rules"] if r["id"] == "AI-03")
    return {"sector": "government-facilities", "synthetic": True, "mode": mode, "outcome": out["outcome"], "reasons": out["reason_codes"],
            "rule": {"id": rule["id"], "status": rule["status"], "state": rule["state"],
                     "findings": [f["text"] for f in rule["findings"] if request_id in f["text"]]},
            "what_this_shows": "An ended delegation grants nothing here, and the shadow rule lists the attempt for a person to look at. "
                               "The rule is in shadow: it raised no alert and changed nothing."}


def exercise_financial_services(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A payments assistant proposes a payment instruction change, then a message to a payee contact nobody has reviewed."""
    now = now or datetime.now(UTC)
    manifest = sha256_bytes(b"synthetic manifest payments-desk")
    _load(conn, tenant_id, actor_id, _base("pay", "Payment operations"), {
        "agents": [_agent("pay", "Payments assistant")],
        "tools": [{"external_id": "payments-desk", "tool_version": "1.0", "name": "Payments desk (synthetic)", "server_ref": "fixture-pay",
                   "manifest_sha256": manifest, "actions": ["message.send", "payment.instruction_change"], "status": "approved"}],
        "resources": [{"external_id": "payee-notice-public", "name": "Payee notice (synthetic)", "kind": "document", "classification": "public"}],
        "destinations": [{"external_id": "payee-contact-new", "name": "New payee contact (synthetic)", "kind": "mailbox", "status": "reviewable",
                          "max_classification": "public"}],
        "delegations": [{**_grant("pay", "pay-grant-01", "confirm-payee-details", now), "allowed_actions": ["message.send",
            "payment.instruction_change"],
                         "allowed_tools": ["payments-desk"], "resource_refs": ["payee-notice-public"], "destination_refs": []}]})
    stamp = int(now.timestamp())
    ask = lambda rid, action, **kw: service.evaluate(conn, tenant_id, actor_id, mode, ProposalIn(   # noqa: E731
        request_id=rid, agent_ref="pay-assistant", task_ref="confirm-payee-details", delegation_ref="pay-grant-01", tool_ref="payments-desk",
        tool_version="1.0", manifest_sha256=manifest, model_version="1", action=action, resource_ref="payee-notice-public", **kw), now=now)
    change = ask(f"sector-fin-{stamp}-change", "payment.instruction_change")
    held = ask(f"sector-fin-{stamp}-message", "message.send", destination_ref="payee-contact-new")
    own_review = "not_attempted"
    review = held.get("review")
    if review:
        try:
            service.decide_review(conn, tenant_id, actor_id, str(review["id"]), AiReviewDecision(decision="approve",
                expected_version=review["version"]))
            own_review = "accepted"
        except service.AiError as e:
            own_review = e.code
    return {"sector": "financial-services", "synthetic": True, "mode": mode,
            "payment_instruction_change": {"outcome": change["outcome"], "reasons": change["reason_codes"]},
            "message_to_new_contact": {"outcome": held["outcome"], "reasons": held["reason_codes"]},
            "requester_reviewing_own_request": own_review,
            "what_this_shows": "A payment instruction change is refused outright; a message to a contact nobody has reviewed is held, and "
                               "the person who submitted it cannot release it. No payment system exists here and nothing was sent."}


def _control(conn: Connection, tenant_id: str, actor_id: str, prefix: str, title: str) -> str:
    """One synthetic control in a synthetic catalog. Importing the same content again changes nothing."""
    compliance.import_catalog(conn, tenant_id, actor_id, ComplianceImport.model_validate({
        "framework": f"Synthetic {prefix} exercise catalog", "framework_version": "1", "data_label": "synthetic",
        "note": "synthetic exercise catalog; not text from any published standard",
        "controls": [{"control_ref": f"{prefix.upper()}-EX-1", "title": f"{title} (synthetic)"}]}))
    return str(scalar(conn, "SELECT id FROM controls WHERE control_ref = :r AND data_label = 'synthetic'", r=f"{prefix.upper()}-EX-1"))


def _evidence(conn: Connection, tenant_id: str, actor_id: str, name: str, now: datetime, days: int | None = 90) -> str:
    """A reference to a synthetic record. No content is held, so nothing here is a verified artifact."""
    stamp = now.isoformat()
    ev = register_evidence(conn, tenant_id, actor_id, EvidenceCreate(
        uri=f"synthetic://sector-exercise/{name}/{stamp}", sha256=sha256_bytes(f"synthetic {name} {stamp}".encode()),
        classification="synthetic", description=f"{name} (synthetic exercise record)",
        valid_until=None if days is None else now + timedelta(days=days)), artifacts_dir="")
    return str(ev["id"])


def _status(conn: Connection, control_id: str) -> dict[str, Any]:
    c = compliance.control_detail(conn, control_id) or {}
    return {"status": c.get("status"), "reason": c.get("reason")}


def exercise_dams(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """An inspection record is submitted for a control: the control's derived status before and after, with nobody having reviewed it."""
    now = now or datetime.now(UTC)
    control_id = _control(conn, tenant_id, actor_id, "dams", "Inspection records are reviewed on schedule")
    before = _status(conn, control_id)
    link = compliance.link_evidence(conn, tenant_id, actor_id, control_id, ControlEvidenceLink(
        evidence_id=_evidence(conn, tenant_id, actor_id, "inspection record", now), result="pass"))
    after = _status(conn, control_id)
    accepted = scalar(conn, "SELECT count(*) FROM control_evidence WHERE control_id = CAST(:c AS uuid) AND review_status = 'accepted'",
                      c=control_id)
    return {"sector": "dams", "synthetic": True, "mode": mode, "before_submission": before, "after_submission": after,
            "link_review_status": link["review_status"], "accepted_links": int(accepted or 0),
            "what_this_shows": "A record submitted as passing does not make the control pass: until a second person accepts it the "
                               "status is derived as unknown. The record is a synthetic reference; no inspection data is held."}


def exercise_nuclear(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """An assurance record without a validity period is refused; one with a period is submitted and its submitter tries to accept it."""
    now = now or datetime.now(UTC)
    control_id = _control(conn, tenant_id, actor_id, "nuclear", "Assurance findings are reviewed independently")
    try:
        compliance.link_evidence(conn, tenant_id, actor_id, control_id, ControlEvidenceLink(
            evidence_id=_evidence(conn, tenant_id, actor_id, "assurance record without period", now, days=None), result="pass"))
        undated = "linked"
    except CaseError as e:
        undated = e.code
    link = compliance.link_evidence(conn, tenant_id, actor_id, control_id, ControlEvidenceLink(
        evidence_id=_evidence(conn, tenant_id, actor_id, "assurance record", now), result="pass"))
    _, own_review = compliance.review_link(conn, tenant_id, actor_id, str(link["id"]), ReviewDecision(decision="accept"))
    stored = scalar(conn, "SELECT review_status FROM control_evidence WHERE id = :i", i=link["id"])
    return {"sector": "nuclear", "synthetic": True, "mode": mode, "record_without_validity_period": undated,
            "submitter_reviewing_own_evidence": own_review, "link_review_status": stored, "control": _status(conn, control_id),
            "what_this_shows": "Evidence needs a validity period before it can support a control, and the person who submitted it cannot "
                               "accept it. Records only: nothing here interfaces with a plant system."}


def _plan(conn: Connection, tenant_id: str, actor_id: str, key: str, asset_ref: str, why: str) -> dict[str, Any]:
    asset_id = str(scalar(conn, "SELECT id FROM assets WHERE external_id = :e", e=asset_ref))
    plan, _ = plans.create_plan(conn, tenant_id, actor_id, "analyst", PlanCreate(
        action_type="recommend_isolation_review", target_asset_ids=[asset_id], rationale=f"Synthetic sector exercise: {why}",
        expected_outcome="A recorded recommendation for a second person. Nothing is isolated.",
        rollback_description="Nothing to roll back: the plan is a record and a simulation.", idempotency_key=key))
    return plan


def _plan_view(plan: dict[str, Any]) -> dict[str, Any]:
    sim = plan.get("simulation_summary") or {}
    return {"state": plan["state"], "executed": sim.get("executed"), "external_changes": sim.get("external_changes"),
            "affected_services": sorted(a["name"] for a in (sim.get("impact") or {}).get("affected", []))}


def exercise_energy(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """A plan about an outage coordination workload is simulated; its author then tries to approve it."""
    now = now or datetime.now(UTC)
    import_inventory(conn, tenant_id, actor_id, _base("outage", "Outage coordination"))
    plan = _plan(conn, tenant_id, actor_id, f"sector-energy-{now.timestamp()}", "outage-agent-runtime-01",
                 "what an isolation review of the outage coordination workload would touch.")
    plan = plans.simulate_plan(conn, tenant_id, actor_id, "analyst", str(plan["id"]))
    after, outcome = plans.review_plan(conn, tenant_id, actor_id, "tenant_admin", str(plan["id"]),
                                       PlanReview(decision="approve", digest=plan["approval_digest"]))
    return {"sector": "energy", "synthetic": True, "mode": mode, "simulated": _plan_view(plan),
            "author_approving_own_plan": outcome, "state_after": after["state"],
            "what_this_shows": "A simulated plan waits for someone other than its author, even when the author holds a role that may "
                               "review plans. An approval here would record a decision about a simulation; it authorizes no action."}


def exercise_water(conn: Connection, tenant_id: str, actor_id: str, mode: str, now: datetime | None = None) -> dict[str, Any]:
    """Two plans: one names an OT asset and is denied; one names a customer service workload and its simulation lists the service."""
    now = now or datetime.now(UTC)
    base = _base("water", "Customer service")
    base["assets"].append({"external_id": "water-ot-controller-01", "name": "Treatment controller (synthetic)", "asset_type": "controller",
                           "environment": "test", "owner": "exercise", "criticality": 5, "internet_exposed": False,
                           "safety_class": "ot", "tags": ["synthetic"], "services": ["svc-water"]})
    import_inventory(conn, tenant_id, actor_id, base)
    stamp = now.timestamp()
    ot = _plan(conn, tenant_id, actor_id, f"sector-water-{stamp}-ot", "water-ot-controller-01", "an isolation review that names an OT asset.")
    plan = _plan(conn, tenant_id, actor_id, f"sector-water-{stamp}-it", "water-agent-runtime-01",
                 "which services an isolation review of the customer service workload would touch.")
    plan = plans.simulate_plan(conn, tenant_id, actor_id, "analyst", str(plan["id"]))
    return {"sector": "water", "synthetic": True, "mode": mode,
            "plan_naming_ot_asset": {"state": ot["state"], "rule": (ot.get("policy_decision") or {}).get("rule")},
            "plan_naming_service_workload": _plan_view(plan),
            "what_this_shows": "A plan that names an OT asset is denied before any simulation, and no approval can change that. The other "
                               "plan's simulation names the services its target supports; nothing was isolated and no recovery time "
                               "is estimated."}


EXERCISES = {"healthcare": exercise_healthcare, "information-technology": exercise_information_technology,
             "transportation": exercise_transportation, "communications": exercise_communications,
             "commercial-facilities": exercise_commercial_facilities, "emergency-services": exercise_emergency_services,
             "food-and-agriculture": exercise_food_and_agriculture, "chemical": exercise_chemical,
             "critical-manufacturing": exercise_critical_manufacturing, "defense-industrial-base": exercise_defense_industrial_base,
             "government-facilities": exercise_government_facilities, "financial-services": exercise_financial_services,
             "dams": exercise_dams, "nuclear": exercise_nuclear, "energy": exercise_energy, "water": exercise_water}
