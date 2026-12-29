"""Bounded specialist functions: one typed registry, each supported entry wired to an existing tested function.

A specialist is not an agent and not a service. It is a named, read-only function with declared inputs, a
declared output, the records its output rests on, a time budget and an owner. Running one returns a suggestion:
it approves nothing, writes nothing except one audit entry, cannot call another specialist, is never retried,
and takes no input beyond its own typed fields. Entries with no handler say why; nothing is stubbed.
"""
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import Field, ValidationError
from sqlalchemy import Connection

from packages.aigov import cloud, containment, correlate, domains, frameworks, fwversions, response, rules, service, supply, whatif
from packages.aigov.contracts import WhatIfScenario
from packages.aigov.service import AiError
from packages.compliance import service as compliance
from packages.core.audit import audit, verify_chain
from packages.core.db import plain, rows
from packages.detection.alias_suggest import suggest_aliases
from packages.domain.contracts import Strict

REGISTRY_VERSION = "specialists-1.1"   # 1.1: cloud listings, risk coverage, containment readiness, response stage, framework versions
VERIFY_WINDOW = 20_000
_running: ContextVar[str | None] = ContextVar("specialist_running", default=None)


class NoInput(Strict):
    pass


class WindowIn(Strict):
    hours: int = Field(default=24, ge=1, le=168)


class AlertIn(Strict):
    alert_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class IncidentIn(Strict):
    incident_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TopIn(Strict):
    top: int = Field(default=20, ge=1, le=100)


class ScenarioIn(Strict):
    scenario: WhatIfScenario


class ControlsIn(Strict):
    status: Literal["pass", "fail", "unknown", "not_assessed", "expired", "exception"] | None = None


@dataclass(frozen=True)
class Specialist:
    id: str
    title: str
    role: str
    evidence: str                                 # the records its output rests on
    output: tuple[str, ...] = ()                  # keys a result must carry; checked on every run
    inputs: type[Strict] = NoInput
    budget_ms: int = 5000
    owner: str = "platform maintainers"
    handler: Callable[[Connection, Any, datetime], Any] | None = None
    unavailable: str | None = None


def _priorities(conn: Connection, i: TopIn, now: datetime) -> dict[str, Any]:
    items = rows(conn, """SELECT r.score, r.model_version, r.coverage, r.kev_flag, r.computed_at, a.external_id AS asset,
                                 v.external_id AS vulnerability, f.status AS finding_status, r.finding_id
                          FROM risk_assessments r JOIN assets a ON a.id = r.asset_id
                          JOIN vulnerability_findings f ON f.id = r.finding_id JOIN vulnerabilities v ON v.id = f.vulnerability_id
                          WHERE f.status IN ('open', 'candidate') AND r.score IS NOT NULL
                          ORDER BY r.score DESC, r.id LIMIT :n""", n=i.top)
    return {"items": items, "order": "stored heuristic priority, highest first; open and candidate findings that have a score",
            "disclaimer": "A heuristic for ordering review work. Not a probability and not a financial estimate."}


def _data_protection(conn: Connection, i: WindowIn, now: datetime) -> dict[str, Any]:
    since = now - timedelta(hours=i.hours)
    docs = rows(conn, """SELECT trust_label, coalesce(classification, 'unclassified') AS classification, status, count(*) AS n
                         FROM ai_documents GROUP BY 1, 2, 3 ORDER BY 1, 2, 3""")
    checks = rows(conn, """SELECT phase, count(*) AS checks, sum(jsonb_array_length(permitted)) AS permitted,
                                  sum(jsonb_array_length(withheld)) AS withheld
                           FROM ai_retrieval_checks WHERE checked_at >= :s GROUP BY 1 ORDER BY 1""", s=since)
    memory = rows(conn, "SELECT status, count(*) AS n FROM ai_memory_revisions GROUP BY 1 ORDER BY 1")
    return {"window_hours": i.hours, "documents": docs, "retrieval_checks": checks, "memory_revisions": memory,
            "gaps": ["Only requests sent to the retrieval check are counted; a runtime that reads a document without asking is not seen.",
                     "Classifications and trust labels are the tenant's statements; no content is held to check them."]}


def _identity_review(conn: Connection, i: NoInput, now: datetime) -> dict[str, Any]:
    snap = whatif.capture(conn)
    agents = snap["content"]["agents"]
    return {**whatif.baseline(snap["content"], now), "snapshot_digest": snap["digest"],
            "agents_without_an_inventory_identity": sorted(a["ref"] for a in agents if not a["identity_ref"]),
            "note": "Granted access on record. No use of it is observed here."}


def _coverage_gaps(conn: Connection, i: NoInput, now: datetime) -> dict[str, Any]:
    cov = domains.coverage(conn, frameworks.latest_reviews(conn), atlas=fwversions.catalog_input(conn))
    nothing = [{"id": c["id"], "name": c["name"], "domain": c["domain"]} for c in cov["categories"] if not c["controls"]]
    unsent = [{"id": c["id"], "name": c["name"], "missing": c["tenant"]["records_missing"]} for c in cov["categories"]
              if (c.get("tenant") or {}).get("records_missing")]
    return {"registry_version": cov["registry_version"], "categories_total": cov["categories_total"], "summary": cov["summary"],
            "categories_with_no_control": nothing, "categories_whose_records_this_tenant_has_not_sent": unsent,
            "note": "Each dimension is read against its denominator; there is no single coverage figure. A state is what was tested on "
                    "synthetic records, not what is validated or approved for operation."}


def _verify(conn: Connection, i: NoInput, now: datetime) -> dict[str, Any]:
    out = verify_chain(conn, limit=VERIFY_WINDOW)
    return {**out, "checked": "the audit log's hash chain, recomputed from the stored entries",
            "note": "ok is null when more entries remain than one run checks; that is not a pass."}


SPECIALISTS: tuple[Specialist, ...] = (
    Specialist("inventory_reconciliation", "Inventory reconciliation",
               "Suggests where an inventory product name may be the same product as a reference name.",
               "software components and product aliases; each suggestion names its rule", ("items", "suggester_version"),
               handler=lambda c, i, n: suggest_aliases(c)),
    Specialist("threat_summaries", "Threat summaries", "Would summarize threat reporting relevant to the tenant.",
               "none", unavailable="No threat reporting is loaded: only reference subsets (KEV, NVD, EPSS, ATT&CK, D3FEND). "
                                   "There is nothing to summarize and no summarizer."),
    Specialist("vulnerability_prioritization", "Vulnerability prioritization", "Lists findings by the stored heuristic priority.",
               "risk assessments with their model version and coverage", ("items", "disclaimer"), TopIn, handler=_priorities),
    Specialist("identity_review", "Identity and delegation review",
               "Lists delegations that are not usable now and why, and agents with no inventory identity.",
               "AI inventory: agents, delegations and the identities they name", ("usable", "unusable"), handler=_identity_review),
    Specialist("cloud_evidence", "Cloud evidence", "Lists accounts and counts from imported cloud listings, with the age of each export.",
               "cloud resource listings an operator imported; an inventory with its stated age, not coverage", ("accounts",),
               handler=lambda c, i, n: cloud.view(c)),
    Specialist("ai_event_analysis", "AI event analysis", "Evaluates the AI rules read-only over a recent window.",
               "AI events and decisions; every rule reports what it examined", ("rules",), WindowIn, 10000,
               handler=lambda c, i, n: rules.evaluate(c, i.hours, n)),
    Specialist("mcp_governance", "Tool and component governance", "Lists AI components and tool manifests with open points.",
               "component records; digests are declared, never verified", ("items",), handler=lambda c, i, n: supply.view(c, n)),
    Specialist("data_protection", "Data protection", "Counts document rules, retrieval checks and memory revisions.",
               "document references, retrieval checks and memory revisions (metadata only)", ("documents", "retrieval_checks", "gaps"),
               WindowIn, handler=_data_protection),
    Specialist("incident_timelines", "Incident timelines", "Lists the records related to one AI alert, exact joins apart from inferred.",
               "the alert, its decision, run, events and review", ("alert", "related", "counterevidence", "gaps"), AlertIn,
               handler=lambda c, i, n: correlate.related(c, i.alert_id)),
    Specialist("dependency_analysis", "Dependency analysis", "Returns the declared AI inventory as one digest-stamped view.",
               "AI inventory tables", ("content", "digest"), handler=lambda c, i, n: whatif.as_of(c, None)),
    Specialist("simulation", "Simulation", "Runs one what-if on the current inventory without storing it.",
               "AI inventory snapshot taken for this run", ("tasks", "unknowns"), ScenarioIn,
               handler=lambda c, i, n: {**whatif.evaluate((s := whatif.capture(c))["content"], n, i.scenario.model_dump()),
                                        "snapshot_digest": s["digest"]}),
    Specialist("compliance_mapping", "Compliance mapping", "Lists controls with the status derived from evidence on file.",
               "controls, accepted evidence links and exceptions; a status is derived, never stored", ("items",), ControlsIn,
               handler=lambda c, i, n: {"items": compliance.list_controls(c, n, status=i.status),
                                        "disclaimer": "Evidence on file, not a statement of compliance."}),
    Specialist("mitigation_planning", "Mitigation planning", "Would draft a response plan.",
               "none", unavailable="A plan is written by a person and reviewed by another; nothing here drafts one, by design."),
    Specialist("independent_verification", "Independent verification", "Recomputes the audit log's hash chain.",
               "audit log entries", ("ok", "note"), budget_ms=20000, handler=_verify),
    Specialist("executive_summaries", "Executive summaries", "Would write a summary for leadership.",
               "none", unavailable="No summary generator exists. The assistant restates cited records and is not wired here."),
    Specialist("governance_checks", "Governance checks", "Reports which collectors send AI events and what cannot be said.",
               "AI events by source and the inventory", ("sources", "note"), handler=lambda c, i, n: service.coverage(c, n)),
    Specialist("risk_coverage_review", "Risk coverage review",
               "Lists the AI risk categories no control addresses and those whose records this tenant has not sent.",
               "the maintainers' risk registry, its controls' tests, and which kinds of record the tenant has sent",
               ("summary", "categories_with_no_control"), handler=_coverage_gaps),
    Specialist("containment_readiness", "Containment readiness",
               "Lists, for one alert, the facts a containment proposal would be checked against. It proposes nothing.",
               "the alert, the denied requests it holds, stored what-ifs, open containments and the asset's class", ("alert", "agents", "note"),
               AlertIn, handler=lambda c, i, n: containment.readiness(c, i.alert_id)),
    Specialist("response_status", "Incident response status",
               "Shows where an incident's response stands and what stands in the way of closing it.",
               "the incident and the local containments that name it; the stage is derived on read", ("stage", "closing_problems"),
               IncidentIn, handler=lambda c, i, n: response.stage(c, i.incident_id, n)),
    Specialist("framework_versions", "Framework versions", "Lists the stored ATLAS versions and which one is in use.",
               "framework versions stored from operator-supplied files", ("items", "note"),
               handler=lambda c, i, n: fwversions.versions(c, fwversions.ATLAS)),
)
BY_ID = {s.id: s for s in SPECIALISTS}


def catalog() -> dict[str, Any]:
    return {"version": REGISTRY_VERSION,
            "rules": ["A result is a suggestion: it approves nothing and is not verified by being returned.",
                      "A specialist cannot call another specialist and is never retried.",
                      "Inputs are the typed fields listed; anything else is refused.",
                      "No specialist calls a model, a network or a tool; cost budget: none."],
            "items": [{"id": s.id, "title": s.title, "role": s.role, "available": s.handler is not None,
                       "unavailable_reason": s.unavailable, "inputs": s.inputs.model_json_schema()["properties"] if s.handler else {},
                       "output_keys": list(s.output), "evidence": s.evidence, "budget_ms": s.budget_ms, "owner": s.owner}
                      for s in SPECIALISTS]}


def run(conn: Connection, tenant_id: str, actor_id: str, specialist_id: str, raw: dict[str, Any], now: datetime | None = None) -> dict[str, Any]:
    spec = BY_ID.get(specialist_id)
    if spec is None:
        raise AiError(404, "not_found", "No such specialist.")
    if spec.handler is None:
        raise AiError(409, "specialist_unavailable", spec.unavailable or "Not available.")
    if _running.get() is not None:
        raise AiError(409, "nested_specialist", "A specialist cannot start another specialist.")
    try:
        given = spec.inputs.model_validate(raw)
    except ValidationError as e:
        raise AiError(422, "invalid_input", "; ".join(f"{'.'.join(str(p) for p in x['loc'])}: {x['msg']}" for x in e.errors()[:5])) from None
    now = now or datetime.now(UTC)
    token, started = _running.set(spec.id), time.monotonic()
    try:
        result = spec.handler(conn, given, now)
    finally:
        _running.reset(token)
    elapsed = int((time.monotonic() - started) * 1000)
    head = {"specialist": spec.id, "registry_version": REGISTRY_VERSION, "elapsed_ms": elapsed, "budget_ms": spec.budget_ms,
            "kind_of_result": "suggestion from recorded data; not verified, approves nothing", "evidence": spec.evidence}
    if result is None:
        status, body = "nothing_found", None
    elif elapsed > spec.budget_ms:
        status, body = "over_budget", None            # a late answer is not delivered; nothing is retried
    elif missing := [k for k in spec.output if k not in result]:
        raise AiError(500, "output_contract", f"The handler's result lacks {', '.join(missing)}.")
    else:
        status, body = "completed", plain(result)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.specialist.run", object_type="ai_specialist",
          reason=f"{spec.id}: {status}")
    return {**head, "status": status, "result": body}
