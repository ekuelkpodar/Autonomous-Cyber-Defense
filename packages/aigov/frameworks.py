"""Reference records for published frameworks, and proposed links from this platform's AI rules to them.

Identifiers and titles only: no framework text is bundled. A framework whose identifiers were not read from its
publisher's page is listed with its source and no items. Every link below is PROPOSED: the maintainers' reading,
reviewed by nobody, backed by no evidence. Nothing here states or implies conformance or certification.
"""
import json
from pathlib import Path
from typing import Any

from sqlalchemy import Connection

from packages.aigov import rules
from packages.core.audit import audit
from packages.core.db import execute, rows

FRAMEWORKS_VERSION = "ai-frameworks-2026.12.3"
_ATLAS_DIR = Path(__file__).resolve().parents[2] / "fixtures/public/atlas"
_ATLAS_META = json.loads((_ATLAS_DIR / "SNAPSHOT.json").read_text())
_ATLAS = json.loads((_ATLAS_DIR / _ATLAS_META["file"]).read_text())
_ATLAS_NAMES = {t["id"]: t["name"] for t in _ATLAS["techniques"]}
# A sub-technique's own name is often one word ("Memory", "Indirect"), so it is shown after its parent's.
_ATLAS_TECHNIQUES = tuple((t["id"], f"{_ATLAS_NAMES[t['specializes']]}: {t['name']}" if t["specializes"] else t["name"])
                          for t in _ATLAS["techniques"])
ATLAS_DETAIL = {t["id"]: {"kind": "sub-technique" if t["specializes"] else "technique", "tactics": t["tactics"],
                          "specializes": t["specializes"]} for t in _ATLAS["techniques"]}
READ = "2026-12-20"
BUNDLED_ATLAS_VERSION = str(_ATLAS["version"])
OWASP_LICENCE = ("Site footer: content is Creative Commons Attribution-ShareAlike 4.0 unless otherwise specified. The licence "
                 "statement inside the document itself was not read. Identifiers and titles are reproduced with attribution to "
                 "the OWASP Gen AI Security Project.")

FRAMEWORKS: tuple[dict[str, Any], ...] = (
    {"id": "owasp-llm-2025", "title": "OWASP Top 10 for LLM Applications", "version": "2025",
     "source_url": "https://genai.owasp.org/llm-top-10/", "identifiers": "read_from_publisher_page", "read_on": READ,
     "licence_note": OWASP_LICENCE,
     "items": (("LLM01:2025", "Prompt Injection"), ("LLM02:2025", "Sensitive Information Disclosure"), ("LLM03:2025", "Supply Chain"),
               ("LLM04:2025", "Data and Model Poisoning"), ("LLM05:2025", "Improper Output Handling"), ("LLM06:2025", "Excessive Agency"),
               ("LLM07:2025", "System Prompt Leakage"), ("LLM08:2025", "Vector and Embedding Weaknesses"), ("LLM09:2025", "Misinformation"),
               ("LLM10:2025", "Unbounded Consumption")),
     "gaps": "The publisher's site also links a 2026 edition; it was not read and is not listed."},
    {"id": "owasp-agentic-2026", "title": "OWASP Top 10 For Agentic Applications", "version": "2026",
     "source_url": "https://genai.owasp.org/top-10-for-agentic-applications-2026/", "identifiers": "read_from_publisher_page",
     "read_on": READ, "licence_note": OWASP_LICENCE,
     "items": (("ASI01", "Agent Goal Hijack"), ("ASI02", "Tool Misuse and Exploitation"), ("ASI03", "Identity and Privilege Abuse"),
               ("ASI04", "Agentic Supply Chain Vulnerabilities"), ("ASI05", "Unexpected Code Execution (RCE)"),
               ("ASI06", "Memory & Context Poisoning"), ("ASI07", "Insecure Inter-Agent Communication"), ("ASI08", "Cascading Failures"),
               ("ASI09", "Human-Agent Trust Exploitation"), ("ASI10", "Rogue Agents")),
     "gaps": "No version string beyond the year was shown on the page."},
    {"id": "nist-ai-rmf-1.0", "title": "NIST AI Risk Management Framework", "version": "1.0 (NIST AI 100-1)",
     "source_url": "https://airc.nist.gov/airmf-resources/airmf/5-sec-core/", "identifiers": "read_from_publisher_page", "read_on": READ,
     "licence_note": "No copyright statement was on the pages read; only the four function names are listed here.",
     "items": (("GOVERN", "Govern"), ("MAP", "Map"), ("MEASURE", "Measure"), ("MANAGE", "Manage")),
     "gaps": "Functions only. Categories and subcategories were not read and are not listed. The document number comes from "
             "a link target, the exact publication date was not found."},
    {"id": "nist-csf-2.0", "title": "The NIST Cybersecurity Framework (CSF)", "version": "2.0 (NIST CSWP 29, February 26, 2024)",
     "source_url": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf", "identifiers": "read_from_publisher_page", "read_on": READ,
     "licence_note": "The document names a 'Copyright, Use, and Licensing Statements' page that was not read. Only function and "
                     "category identifiers and names from its Table 1 are listed here, attributed to NIST.",
     "items": (("GV", "GOVERN"), ("ID", "IDENTIFY"), ("PR", "PROTECT"), ("DE", "DETECT"), ("RS", "RESPOND"), ("RC", "RECOVER"),
               ("GV.OC", "Organizational Context"), ("GV.RM", "Risk Management Strategy"),
               ("GV.RR", "Roles, Responsibilities, and Authorities"), ("GV.PO", "Policy"), ("GV.OV", "Oversight"),
               ("GV.SC", "Cybersecurity Supply Chain Risk Management"), ("ID.AM", "Asset Management"), ("ID.RA", "Risk Assessment"),
               ("ID.IM", "Improvement"), ("PR.AA", "Identity Management, Authentication, and Access Control"),
               ("PR.AT", "Awareness and Training"), ("PR.DS", "Data Security"), ("PR.PS", "Platform Security"),
               ("PR.IR", "Technology Infrastructure Resilience"), ("DE.CM", "Continuous Monitoring"),
               ("DE.AE", "Adverse Event Analysis"), ("RS.MA", "Incident Management"), ("RS.AN", "Incident Analysis"),
               ("RS.CO", "Incident Response Reporting and Communication"), ("RS.MI", "Incident Mitigation"),
               ("RC.RP", "Incident Recovery Plan Execution"), ("RC.CO", "Incident Recovery Communication")),
     "gaps": "Functions and the 22 categories only, read from the text of the publisher's PDF. Subcategories, their wording and "
             "the function descriptions are not listed."},
    {"id": "mitre-atlas", "title": "MITRE ATLAS", "version": _ATLAS["version"],
     "source_url": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml",
     "identifiers": "read_from_publisher_page", "read_on": READ,
     "licence_note": "The repository's LICENSE file is the Apache License, Version 2.0, copyright MITRE. Identifiers and names "
                     "are reproduced with attribution to MITRE ATLAS.",
     # Tactics and techniques both come from the derived file, so a name here cannot drift from it.
     "items": tuple((t["id"], t["name"]) for t in _ATLAS["tactics"]) + _ATLAS_TECHNIQUES,
     "gaps": f"Identifiers and names of the {len(_ATLAS['tactics'])} tactics and {len(_ATLAS_TECHNIQUES)} techniques and "
             "sub-techniques, derived from the "
             "publisher's data file (see fixtures/public/atlas/SNAPSHOT.json). Descriptions, mitigations and case studies are not "
             "loaded. The file read says it is deprecated and no longer updated, so a newer release may differ. No AI event or "
             "alert is mapped to a technique: the links below relate a rule to a technique by the maintainers' reading only."},
    {"id": "mitre-attack", "title": "MITRE ATT&CK", "version": "see the loaded dataset", "source_url": "https://attack.mitre.org/",
     "identifiers": "loaded_elsewhere", "read_on": None, "licence_note": "Recorded with the loaded dataset.", "items": (),
     "gaps": "A subset is loaded as reference data (techniques table). No AI rule is mapped to a technique."},
    {"id": "mitre-d3fend", "title": "MITRE D3FEND", "version": "see the loaded dataset", "source_url": "https://d3fend.mitre.org/",
     "identifiers": "loaded_elsewhere", "read_on": None, "licence_note": "Recorded with the loaded dataset.", "items": (),
     "gaps": "A subset is loaded as reference data (countermeasures table)."},
)

# (rule, framework, item, why the maintainers think they relate)
_LINKS: tuple[tuple[str, str, str, str], ...] = (
    ("AI-02", "owasp-llm-2025", "LLM06:2025", "A tool requested outside the delegated task is an agent asking for more than it was given."),
    ("AI-02", "owasp-agentic-2026", "ASI02", "The rule fires on a tool request the delegation does not name."),
    ("AI-03", "owasp-agentic-2026", "ASI03", "Revoked, stale or overbroad delegations are standing privileges an agent could use."),
    ("AI-04", "owasp-llm-2025", "LLM02:2025", "The rule fires when restricted data is proposed for a destination not approved for it."),
    ("AI-05", "owasp-llm-2025", "LLM01:2025",
     "Untrusted retrieved content followed by a sensitive request is the pattern indirect injection produces; the rule does not inspect content."),
    ("AI-05", "owasp-agentic-2026", "ASI01", "Same pattern, read as a possible change of the agent's goal."),
    ("AI-06", "owasp-llm-2025", "LLM03:2025", "An unapproved manifest, model or tool revision is a supply-chain change."),
    ("AI-06", "owasp-agentic-2026", "ASI04", "Same, for agent components."),
    ("AI-07", "owasp-agentic-2026", "ASI06", "A memory revision without trusted provenance is how poisoned memory would be recorded."),
    ("AI-08", "owasp-llm-2025", "LLM08:2025", "Retrieval that disagrees with the source's access rule is a retrieval-layer weakness."),
    ("AI-09", "owasp-llm-2025", "LLM10:2025", "A call limit exceeded is consumption beyond what the delegation allows."),
    ("AI-10", "owasp-agentic-2026", "ASI10", "A tool result with no matching allow decision is activity outside what was authorized."),
    ("AI-11", "owasp-agentic-2026", "ASI08", "Delegation cycles and over-long chains are how one failure reaches many agents."),
    ("AI-16", "nist-ai-rmf-1.0", "MEASURE", "Collector freshness and trace completeness say what monitoring can and cannot measure."),
    ("AI-03", "nist-ai-rmf-1.0", "GOVERN", "Reviewing delegations is an accountability practice."),
    ("AI-03", "nist-csf-2.0", "PR.AA", "Revoked, stale or overbroad delegations are a matter of managing what an identity may access."),
    ("AI-16", "nist-csf-2.0", "DE.CM", "Collector freshness says whether monitoring of AI activity is in fact continuous."),
    ("AI-02", "mitre-atlas", "AML.T0053", "A tool requested outside the delegated task resembles a tool invocation an adversary induced; "
                                          "the rule cannot tell why the tool was requested."),
    ("AI-04", "mitre-atlas", "AML.T0086", "Restricted data proposed for an unapproved destination through a tool resembles this technique; "
                                          "the rule sees a proposal, not a transfer."),
    ("AI-05", "mitre-atlas", "AML.T0051.001", "Untrusted retrieved content followed by a sensitive request is the pattern indirect "
                                              "injection would produce; the rule does not inspect content."),
    ("AI-06", "mitre-atlas", "AML.T0010", "An unapproved manifest, model or tool revision is what a supply-chain compromise would change; "
                                          "most such changes are ordinary updates."),
    ("AI-07", "mitre-atlas", "AML.T0080.000", "A memory revision without trusted provenance is how poisoned agent memory would be recorded."),
    ("AI-09", "mitre-atlas", "AML.T0034.002", "A call limit exceeded resembles resource consumption through an agent; the rule knows the "
                                              "count, not the cause."),
)


def link_keys() -> set[tuple[str, str, str]]:
    return {(rule, framework, item) for rule, framework, item, _ in _LINKS}


def _stored_atlas(base: dict[str, Any], atlas: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """The ATLAS entry built from a stored version that was put in use, instead of the bundled list."""
    recs = {r["id"]: r for r in atlas["records"]}
    listed = [r for r in atlas["records"] if r["kind"] != "mitigation"]
    items = tuple((r["id"], f"{recs[r['parent']]['name']}: {r['name']}" if r["kind"] == "sub-technique" and r["parent"] in recs else r["name"])
                  for r in sorted(listed, key=lambda r: (r["kind"] != "tactic", r["id"])))
    detail = {r["id"]: {"kind": r["kind"], "tactics": list(r["related"]) if r["kind"] == "technique" else [], "specializes": r["parent"]}
              for r in listed if r["kind"] != "tactic"}
    v = atlas["version"]
    entry = {**base, "version": v["version"], "items": items, "read_on": None, "identifiers": "stored_version",
             "list_source": {"kind": "stored_version", "version_id": str(v["id"]), "source_sha256": v["source_sha256"],
                             "imported_at": v["imported_at"], "in_use_since": v["activated_at"], "put_in_use_by": v["activated_by"],
                             "publisher_note": v["publisher_note"]},
             "mitigations": [{"id": r["id"], "name": r["name"], "techniques": list(r["related"])}
                             for r in atlas["records"] if r["kind"] == "mitigation"],
             "gaps": f"Identifiers, names and the publisher's own relations of {len(items)} tactics, techniques and sub-techniques and "
                     f"{sum(1 for r in atlas['records'] if r['kind'] == 'mitigation')} mitigations, read from a file an operator supplied. "
                     "Descriptions and case studies are not held. A mitigation listed here is the publisher's statement about a technique; "
                     "it says nothing about what is deployed. No AI event or alert is mapped to a technique."}
    return entry, detail


def catalog(reviews: dict[tuple[str, str, str], dict[str, Any]] | None = None, atlas: dict[str, Any] | None = None) -> dict[str, Any]:
    """``reviews``: the tenant's newest review per link, as ``reviews.latest`` returns it. A review made for another
    catalog version does not carry over: the link is proposed again and the earlier review is only mentioned.
    ``atlas``: a stored ATLAS version that was put in use (``{"version": row, "records": [...]}``); without it the
    bundled list applies. A link whose identifier the version in use lacks is flagged, never dropped or re-pointed."""
    reviews = reviews or {}
    known_rules = {r["id"] for r in rules.catalog()["rules"]}
    shown, detail = list(FRAMEWORKS), ATLAS_DETAIL
    if atlas:
        entry, detail = _stored_atlas(next(f for f in FRAMEWORKS if f["id"] == "mitre-atlas"), atlas)
        shown = [entry if f["id"] == "mitre-atlas" else f for f in FRAMEWORKS]
    else:
        shown = [{**f, "list_source": {"kind": "bundled"}} if f["id"] == "mitre-atlas" else f for f in FRAMEWORKS]
    bundled = {f["id"]: dict(f["items"]) for f in FRAMEWORKS}
    items_of = {f["id"]: dict(f["items"]) for f in shown}
    links = []
    for rule, framework, item, why in _LINKS:
        assert rule in known_rules and item in bundled[framework], (rule, framework, item)   # a link never points at nothing
        r = reviews.get((rule, framework, item))
        current = r if r and r["catalog_version"] == FRAMEWORKS_VERSION else None
        missing = item not in items_of[framework]
        links.append({"rule": rule, "framework": framework, "item": item, "item_title": items_of[framework].get(item, bundled[framework][item]),
                      "rationale": why, "in_version_in_use": not missing,
                      "status": "not_in_version_in_use" if missing else f"{current['decision']}_by_reviewer" if current else "proposed",
                      "reviewer": str(current["reviewed_by"]) if current else None, "reviewed_at": current["reviewed_at"] if current else None,
                      "review_reason": current["reason"] if current else None,
                      "earlier_review": {"catalog_version": r["catalog_version"], "decision": r["decision"]} if r and not current else None,
                      "evidence_status": "none"})
    linked = {x["rule"] for x in links}
    return {"version": FRAMEWORKS_VERSION,
            "note": "Reference identifiers and proposed links only. A reviewed link is one person's opinion that the link is apt; "
                    "none is verified, none has evidence attached, and nothing here states conformance with or certification "
                    "against any framework." + ("" if any(x["status"].endswith("_by_reviewer") for x in links) else " No link has been reviewed."),
            "frameworks": [{**f, "items": [{"id": i, "title": t, **(detail.get(i, {}) if f["id"] == "mitre-atlas" else {})}
                                           for i, t in f["items"]]} for f in shown],
            "links": links, "verified_links": 0,
            "links_not_in_version_in_use": sum(1 for x in links if x["status"] == "not_in_version_in_use"),
            "reviewed_links": sum(1 for x in links if x["status"].endswith("_by_reviewer")),
            "rules_without_a_link": sorted(known_rules - linked)}


def latest_reviews(conn: Connection) -> dict[tuple[str, str, str], dict[str, Any]]:
    return {(r["rule_id"], r["framework"], r["item"]): r for r in rows(conn, """
        SELECT DISTINCT ON (rule_id, framework, item) rule_id, framework, item, catalog_version, decision, reason, reviewed_by, reviewed_at
        FROM ai_framework_link_reviews ORDER BY rule_id, framework, item, seq DESC LIMIT 1000""")}


def review_link(conn: Connection, tenant_id: str, actor_id: str, rule: str, framework: str, item: str, decision: str, reason: str) -> dict[str, Any]:
    """Record one person's decision on one proposed link, for the present catalog version. Append-only: a later
    decision is a new row. It changes no rule, no alert and no evidence."""
    if (rule, framework, item) not in link_keys():
        raise LookupError("No such proposed link.")
    execute(conn, """INSERT INTO ai_framework_link_reviews (tenant_id, rule_id, framework, item, catalog_version, decision, reason, reviewed_by)
                     VALUES (:t, :r, :f, :i, :v, :d, :why, CAST(:u AS uuid))""",
            t=tenant_id, r=rule, f=framework, i=item, v=FRAMEWORKS_VERSION, d=decision, why=reason, u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"ai.framework_link.{decision}", object_type="ai_framework_link",
          object_id=f"{rule}|{framework}|{item}", reason=f"catalog {FRAMEWORKS_VERSION}")
    return next(x for x in catalog(latest_reviews(conn))["links"] if (x["rule"], x["framework"], x["item"]) == (rule, framework, item))
