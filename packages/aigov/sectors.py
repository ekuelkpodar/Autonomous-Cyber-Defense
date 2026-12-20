"""Sector profiles: sixteen proposed, synthetic templates, three of them exercised by tests.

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

from packages.aigov import datasec, demo, service, whatif
from packages.aigov.contracts import AiInventoryImport, DocumentImport, RetrievalCheckIn
from packages.connectors.ingest import import_inventory
from packages.domain.contracts import Strict

SECTORS_VERSION = "sector-profiles-2026.12.1"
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
       ["document version and digest on record", REVIEW], ["share of procedure documents with a stated source"], [OBSERVE_ONLY]),
    _p("commercial-facilities", "Commercial Facilities Sector", "Building service continuity", ["building management", "access services"],
       ["declared service dependencies", "what-if run with its snapshot digest"], ["services with a declared fallback"]),
    _p("communications", "Communications Sector", "Provider fallback", ["network operations support", "customer messaging"],
       ["declared destinations and their review status", "what-if run"], ["tasks that stay met when one provider is unavailable"]),
    _p("critical-manufacturing", "Critical Manufacturing Sector", "Approved software revision", ["production planning", "quality records"],
       ["component approval pinned to a version and declared digest"], ["components in use that match their approval"], [OBSERVE_ONLY]),
    _p("dams", "Dams Sector", "Safety review evidence", ["inspection records", "operations support"],
       ["evidence linked to a control and accepted by a second person"], ["controls with current accepted evidence"], [OBSERVE_ONLY]),
    _p("defense-industrial-base", "Defense Industrial Base Sector", "Supplier access review", ["supplier collaboration", "engineering data"],
       ["delegations with their validity and delegator", REVIEW], ["delegations past their end that are still listed"],
       data=["internal", "restricted"]),
    _p("emergency-services", "Emergency Services Sector", "Dispatch continuity", ["call handling support", "dispatch"],
       ["declared dependencies with redundancy flags", "what-if run"], ["dispatch tasks that stay met under a single loss"],
       ["No agent action may delay or replace a human dispatcher's decision.", OBSERVE_ONLY]),
    _p("energy", "Energy Sector", "Recovery approval workflow", ["outage coordination", "market operations"],
       ["plan with simulation result and independent review"], ["plans reviewed by someone other than the author"], [OBSERVE_ONLY]),
    _p("financial-services", "Financial Services Sector", "Independent payment verification", ["payment operations", "customer service"],
       ["decision record requiring review for a payment instruction change", REVIEW], ["held requests released by a second person"],
       data=["internal", "restricted"]),
    _p("food-and-agriculture", "Food and Agriculture Sector", "Supplier disruption", ["supply planning", "logistics"],
       ["declared supplier dependencies", "what-if run"], ["services with more than one declared supplier"]),
    _p("government-facilities", "Government Services and Facilities Sector", "Contractor delegation expiry",
       ["facility services", "citizen services"],
       ["delegations with an end date", "rule AI-03 evaluation"], ["delegations that ended and were not renewed silently"],
       also_called="Government Facilities"),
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
       ["evidence accepted by a second person", REVIEW], ["reviews done by someone other than the author"],
       [OBSERVE_ONLY, "Nothing here interfaces with a plant system; records only."], data=["restricted"],
       also_called="Nuclear Reactors, Materials and Waste"),
    _p("transportation", "Transportation Systems Sector", "Freight booking authorization", ["freight booking", "broker messaging"],
       ["decision records with policy version and reasons", "alert from a denied request", REVIEW],
       ["prohibited fixture requests that were denied"], status="exercised", exercise_uses="packages.aigov.demo.seed_freight"),
    _p("water", "Water and Wastewater Sector", "Service recovery exercise", ["customer service", "operations support"],
       ["plan with simulation result and independent review"], ["services with a stated recovery objective"], [OBSERVE_ONLY],
       also_called="Water and Wastewater Systems"),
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


EXERCISES = {"healthcare": exercise_healthcare, "information-technology": exercise_information_technology,
             "transportation": exercise_transportation}
