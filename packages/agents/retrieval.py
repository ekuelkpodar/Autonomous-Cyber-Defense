"""Question answering over the tenant's own records, with citations that are checked.

Three steps, each of which can end in an abstention:

1. **Retrieve.** The question is reduced to plain search terms. Constant queries on the tenant
   connection (so row-level security applies) fetch records whose text contains a term. Matching is
   lexical: no embedding, no model, nothing leaves the database.
2. **Compose.** The passages go through the agent gateway like any other request. The gateway has
   no tools; the only provider is the deterministic mock.
3. **Check.** Every claim must cite a retrieved passage, name something that passage contains, and
   mention no vulnerability id or address that its passages lack. One failure withholds the answer.

The check is lexical. It catches a wrong or invented identifier; it cannot tell whether a sentence
is a fair reading of a record. An answer is a list of what matching records say, not a conclusion.
"""
import re
import uuid
from typing import Any

from sqlalchemy.engine import Connection

from packages.agents import gateway
from packages.agents.contracts import AgentOutput, AgentRequest, EvidenceItem
from packages.agents.providers import Provider
from packages.core.db import rows

RETRIEVAL_VERSION = "lexical-1"
MAX_TERMS = 12
PER_SOURCE = 50          # candidates read per record kind, newest first
MAX_PASSAGES = 8
STOPWORDS = frozenset("""a about all an and any are as at be been by can did do does for from had has have how i in is it its
me my of on or our show tell that the their there these this those to us was we were what when where which who why will with
you your list give many much most which""".split())
_TOKEN = re.compile(r"[a-z0-9]+(?:[-._:][a-z0-9]+)*")
_SPECIFIC = re.compile(r"\b(?:CVE-\d{4}-\d{3,}|FIXTURE-[A-Z]+-\d+|(?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)

# Each query is a constant. :p is an array of '%term%' patterns built from characters [a-z0-9-._:] only.
SOURCES: dict[str, str] = {
    "asset": """
        SELECT s.id, s.external_id, s.asset_type, s.environment, s.criticality, s.internet_exposed, s.lifecycle,
               concat_ws(' ', s.external_id, s.name, s.asset_type, s.environment, s.owner) AS hay
        FROM assets s
        WHERE lower(concat_ws(' ', s.external_id, s.name, s.asset_type, s.environment, s.owner)) LIKE ANY(:p)
        ORDER BY s.created_at DESC, s.id LIMIT :n""",
    "alert": """
        SELECT a.id, a.rule_id, a.rule_version, a.severity, a.status, s.external_id AS asset,
               concat_ws(' ', a.rule_id, a.title, a.severity, a.status, s.external_id, s.name) AS hay
        FROM alerts a LEFT JOIN assets s ON s.id = a.asset_id
        WHERE lower(concat_ws(' ', a.rule_id, a.title, a.severity, a.status, s.external_id, s.name)) LIKE ANY(:p)
        ORDER BY a.created_at DESC, a.id LIMIT :n""",
    "finding": """
        SELECT f.id, v.external_id AS vulnerability, f.status, f.match_basis, v.kev_listed, s.external_id AS asset,
               concat_ws(' ', v.external_id, v.title, v.vendor, v.product, f.status, s.external_id, s.name) AS hay
        FROM vulnerability_findings f JOIN vulnerabilities v ON v.id = f.vulnerability_id
             JOIN assets s ON s.id = f.asset_id
        WHERE lower(concat_ws(' ', v.external_id, v.title, v.vendor, v.product, f.status, s.external_id, s.name)) LIKE ANY(:p)
        ORDER BY f.created_at DESC, f.id LIMIT :n""",
    "incident": """
        SELECT i.id, i.status, i.severity, concat_ws(' ', i.title, i.status, i.severity) AS hay
        FROM incidents i
        WHERE lower(concat_ws(' ', i.title, i.status, i.severity)) LIKE ANY(:p)
        ORDER BY i.created_at DESC, i.id LIMIT :n""",
    "event": """
        SELECT e.id, e.source, e.event_class, e.outcome, e.severity, e.observed_at, s.external_id AS asset,
               concat_ws(' ', e.source, e.event_class, e.outcome, e.severity, s.external_id) AS hay
        FROM events e JOIN assets s ON s.id = e.asset_id
        WHERE lower(concat_ws(' ', e.source, e.event_class, e.outcome, e.severity, s.external_id)) LIKE ANY(:p)
        ORDER BY e.observed_at DESC, e.id LIMIT :n""",
    # A control's or obligation's status is derived on every read and is deliberately not a passage field.
    "control": """
        SELECT c.id, c.control_ref, c.framework, c.framework_version, c.data_label,
               concat_ws(' ', c.control_ref, c.title, c.description, c.framework, c.owner) AS hay
        FROM controls c
        WHERE lower(concat_ws(' ', c.control_ref, c.title, c.description, c.framework, c.owner)) LIKE ANY(:p)
        ORDER BY c.created_at DESC, c.id LIMIT :n""",
    "obligation": """
        SELECT o.id, o.obligation_ref, o.obligation_version, o.kind, o.jurisdiction, o.applicability, o.data_label,
               concat_ws(' ', o.obligation_ref, o.title, o.kind, o.jurisdiction, o.citation, o.scope, o.owner) AS hay
        FROM obligations o
        WHERE lower(concat_ws(' ', o.obligation_ref, o.title, o.kind, o.jurisdiction, o.citation, o.scope, o.owner)) LIKE ANY(:p)
        ORDER BY o.created_at DESC, o.id LIMIT :n""",
    "evidence": """
        SELECT e.id, e.sha256, e.classification, e.collected_at, concat_ws(' ', e.description, e.classification, e.sha256) AS hay
        FROM evidence e
        WHERE lower(concat_ws(' ', e.description, e.classification, e.sha256)) LIKE ANY(:p)
        ORDER BY e.created_at DESC, e.id LIMIT :n""",
}
KIND_ORDER = {k: i for i, k in enumerate(("incident", "alert", "finding", "asset", "control", "obligation", "evidence", "event"))}
OWN_ID = {"asset": "external_id", "alert": "rule_id", "finding": "vulnerability", "control": "control_ref",
          "obligation": "obligation_ref"}   # the field that names the record itself


def select(found: list[dict[str, Any]], limit: int = MAX_PASSAGES) -> list[dict[str, Any]]:
    """Pick passages in turn from each record kind, best first within a kind, so that many records of
    one kind cannot crowd out the others. Deterministic."""
    queues = {k: sorted((p for p in found if p["kind"] == k), key=lambda p: (-p["score"], p["id"])) for k in KIND_ORDER}
    order = sorted(KIND_ORDER, key=lambda k: (-(queues[k][0]["score"] if queues[k] else 0), KIND_ORDER[k]))
    out: list[dict[str, Any]] = []
    while len(out) < limit and any(queues.values()):
        for k in order:
            if queues[k] and len(out) < limit:
                out.append(queues[k].pop(0))
    return out


def terms_of(question: str) -> list[str]:
    """Search terms: lower-case words and identifiers, without filler words, in first-seen order."""
    seen: list[str] = []
    for t in _TOKEN.findall(question.lower()):
        if (len(t) >= 3 or any(c.isdigit() for c in t)) and t not in STOPWORDS and t not in seen:
            seen.append(t)
    return seen[:MAX_TERMS]


def _data(kind: str, r: dict[str, Any]) -> dict[str, Any]:
    d = {k: v for k, v in r.items() if k not in ("id", "hay") and v is not None}
    for k in ("observed_at", "collected_at"):
        if k in d:
            d[k] = d[k].isoformat()
    return d


def retrieve(conn: Connection, question: str) -> dict[str, Any]:
    terms = terms_of(question)
    if not terms:
        return {"terms": [], "unmatched_terms": [], "passages": [], "candidates_limited": []}
    patterns = [f"%{t}%" for t in terms]
    found, limited = [], []
    for kind, sql in SOURCES.items():
        got = rows(conn, sql, p=patterns, n=PER_SOURCE)
        if len(got) == PER_SOURCE:
            limited.append(kind)
        for r in got:
            hay = (r["hay"] or "").lower()
            matched = [t for t in terms if t in hay]
            if matched:
                # A record named exactly by a word of the question ranks above one that merely mentions it.
                named = str(r.get(OWN_ID.get(kind, ""), "")).lower() in terms
                found.append({"id": f"{kind}:{r['id']}", "kind": kind, "matched_terms": matched,
                              "score": len(matched) + (1 if named else 0), "named_by_question": named, "data": _data(kind, r)})
    passages = select(found)
    hit = {t for p in passages for t in p["matched_terms"]}
    return {"terms": terms, "unmatched_terms": [t for t in terms if t not in hit], "passages": passages,
            "matching_records": len(found), "candidates_limited": limited}


def check_support(output: AgentOutput, passages: list[dict[str, Any]]) -> list[str]:
    """Problems with the citations of an answer; empty when every claim passes."""
    by_id = {p["id"]: p for p in passages}
    problems = []
    for i, c in enumerate(output.claims):
        cited = [by_id[e] for e in c.evidence_ids if e in by_id]
        if not cited or len(cited) != len(c.evidence_ids):
            problems.append(f"claim {i} cites a record that was not retrieved")
            continue
        text = c.text.lower()
        values = [{str(v).lower() for v in p["data"].values() if isinstance(v, str) and len(v) >= 3} for p in cited]
        if any(not any(v in text for v in vs) for vs in values):
            problems.append(f"claim {i} names nothing from a record it cites")
        known = " ".join(v for vs in values for v in vs)
        if any(s.lower() not in known for s in _SPECIFIC.findall(c.text)):
            problems.append(f"claim {i} mentions an identifier or address its cited records do not contain")
    return problems


def answer(conn: Connection, tenant_id: str, actor_id: str, question: str, provider: Provider) -> dict[str, Any]:
    """Answer from retrieved records or abstain. Nothing is stored and nothing is acted on."""
    found = retrieve(conn, question)
    base = {"retrieval": {"method": RETRIEVAL_VERSION, "terms": found["terms"], "unmatched_terms": found["unmatched_terms"],
                          "matching_records": found.get("matching_records", 0), "passages_used": len(found["passages"]),
                          "candidates_limited": found["candidates_limited"]},
            "passages": found["passages"], "provider": provider.name, "model": provider.model, "claims": [],
            "note": "Matching is by words in the question, over assets, alerts, findings, incidents, controls, obligations, evidence and "
                    "events of this tenant. An answer lists what matching records say. It is not a conclusion and nothing acts on it."}

    def abstain(reason: str, problems: list[str] | None = None) -> dict[str, Any]:
        return {"status": "abstained", "reason": reason, "problems": problems or [], **base}

    if not found["terms"]:
        return abstain("The question has no searchable words.")
    if not found["passages"]:
        return abstain("No record of this tenant matches the words in the question.")
    ids = [p["id"] for p in found["passages"]]
    req = AgentRequest(tenant_id=tenant_id, request_id=str(uuid.uuid4()), actor_id=actor_id, task_type="grounded_answer",
                       question=question, allowed_read_scope=ids, evidence_ids=ids,
                       evidence=[EvidenceItem(id=p["id"], kind=p["kind"], data=p["data"]) for p in found["passages"]])
    result = gateway.run(req, provider)
    if result.status != "completed" or result.output is None:
        return abstain("The answer step did not return a usable result.", result.problems)
    if not result.output.claims:
        return abstain("The answer step made no statement about the matching records.")
    problems = check_support(result.output, found["passages"])
    if problems:
        return abstain("The answer failed the citation check and is withheld.", problems)
    return {"status": "answered", "reason": None, "problems": [], **base,
            "claims": [{"text": c.text, "citations": c.evidence_ids} for c in result.output.claims],
            "uncertainties": result.output.uncertainties}
