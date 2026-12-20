"""Reference records for published frameworks, and proposed links from this platform's AI rules to them.

Identifiers and titles only: no framework text is bundled. A framework whose identifiers were not read from its
publisher's page is listed with its source and no items. Every link below is PROPOSED: the maintainers' reading,
reviewed by nobody, backed by no evidence. Nothing here states or implies conformance or certification.
"""
from typing import Any

from packages.aigov import rules

FRAMEWORKS_VERSION = "ai-frameworks-2026.12.1"
READ = "2026-12-20"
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
    {"id": "nist-csf-2.0", "title": "NIST Cybersecurity Framework", "version": "2.0",
     "source_url": "https://www.nist.gov/cyberframework", "identifiers": "not_loaded", "read_on": READ, "licence_note": None, "items": (),
     "gaps": "The page read does not list the functions, so no identifier is recorded and nothing is linked to it."},
    {"id": "mitre-atlas", "title": "MITRE ATLAS", "version": None, "source_url": "https://atlas.mitre.org/",
     "identifiers": "not_loaded", "read_on": READ, "licence_note": None, "items": (),
     "gaps": "The site could not be read as text; no version, licence or identifier is recorded and nothing is linked to it."},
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
)


def catalog() -> dict[str, Any]:
    known_rules = {r["id"] for r in rules.catalog()["rules"]}
    items_of = {f["id"]: dict(f["items"]) for f in FRAMEWORKS}
    links = []
    for rule, framework, item, why in _LINKS:
        assert rule in known_rules and item in items_of[framework], (rule, framework, item)   # a link never points at nothing
        links.append({"rule": rule, "framework": framework, "item": item, "item_title": items_of[framework][item], "rationale": why,
                      "status": "proposed", "reviewer": None, "reviewed_at": None, "evidence_status": "none"})
    linked = {x["rule"] for x in links}
    return {"version": FRAMEWORKS_VERSION,
            "note": "Reference identifiers and proposed links only. No link has been reviewed, none is verified, and nothing here "
                    "states conformance with or certification against any framework.",
            "frameworks": [{**f, "items": [{"id": i, "title": t} for i, t in f["items"]]} for f in FRAMEWORKS],
            "links": links, "verified_links": 0,
            "rules_without_a_link": sorted(known_rules - linked)}
