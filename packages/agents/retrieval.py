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
from packages.network_science import snapshot

RETRIEVAL_VERSION = "lexical-1"
CLAIM_CHECK_VERSION = "structured-2"   # field-level check of stated facts, on top of the lexical one
MAX_TERMS = 12
PER_SOURCE = 50          # candidates read per record kind, newest first
MAX_PASSAGES = 8
STOPWORDS = frozenset("""a about all an and any are as at be been by can did do does for from had has have how i in is it its
me my of on or our show tell that the their there these this those to us was we were what when where which who why will with
you your list give many much most which""".split())
_TOKEN = re.compile(r"[a-z0-9]+(?:[-._:][a-z0-9]+)*")
_TOKEN_ANY_CASE = re.compile(_TOKEN.pattern, re.IGNORECASE)
_SPECIFIC = re.compile(r"\b(?:CVE-\d{4}-\d{3,}|FIXTURE-[A-Z]+-\d+|(?:\d{1,3}\.){3}\d{1,3})\b", re.IGNORECASE)

# Each query is a constant. :p is an array of '%term%' patterns built from characters [a-z0-9-._:] only.
# Assets, alerts and findings grow with the tenant, and under row-level security a word match cannot use an index
# (see EVENT_WORD_WINDOW below), so their word match reads the newest RECORD_WORD_WINDOW rows. An older record is
# still found through an index: an asset by its exact identifier, an alert or finding by an asset the question
# matched, a finding by the exact identifier of its advisory (the EXACT queries).
RECORD_WORD_WINDOW = 100_000


def _recent(table: str, columns: str) -> str:
    """The newest rows as a subquery. Its LIMIT keeps the word match outside, so the bound holds."""
    return f"(SELECT id, created_at, {columns} FROM {table} ORDER BY created_at DESC, id LIMIT {RECORD_WORD_WINDOW})"


_ASSET = """
        SELECT s.id, s.external_id, s.asset_type, s.environment, s.criticality, s.internet_exposed, s.lifecycle,
               concat_ws(' ', s.external_id, s.name, s.asset_type, s.environment, s.owner) AS hay
        FROM {src} s
        WHERE {where} ORDER BY s.created_at DESC, s.id LIMIT :n"""
# The asset of an alert or finding is looked up row by row (OFFSET 0 keeps the lookup from being merged into a join):
# joined freely, PostgreSQL read every asset of the tenant to name the assets of a few thousand records. The work is
# now bounded by the records read (at most RECORD_WORD_WINDOW lookups), not by the size of the inventory.
_ALERT = """
        SELECT a.id, a.rule_id, a.rule_version, a.severity, a.status, s.external_id AS asset,
               concat_ws(' ', a.rule_id, a.title, a.severity, a.status, s.external_id, s.name) AS hay
        FROM {src} a LEFT JOIN LATERAL (SELECT external_id, name FROM assets WHERE id = a.asset_id OFFSET 0) s ON true
        WHERE {where} ORDER BY a.created_at DESC, a.id LIMIT :n"""
_FINDING = """
        SELECT f.id, v.external_id AS vulnerability, f.status, f.match_basis, v.kev_listed, s.external_id AS asset,
               concat_ws(' ', v.external_id, v.title, v.vendor, v.product, f.status, s.external_id, s.name) AS hay
        FROM {src} f JOIN vulnerabilities v ON v.id = f.vulnerability_id
             JOIN LATERAL (SELECT external_id, name FROM assets WHERE id = f.asset_id OFFSET 0) s ON true
        WHERE {where} ORDER BY f.created_at DESC, f.id LIMIT :n"""
SOURCES: dict[str, str] = {
    "asset": _ASSET.format(
        src=_recent("assets", "external_id, name, asset_type, environment, owner, criticality, internet_exposed, lifecycle"),
        where="lower(concat_ws(' ', s.external_id, s.name, s.asset_type, s.environment, s.owner)) LIKE ANY(:p)"),
    "alert": _ALERT.format(
        src=_recent("alerts", "rule_id, rule_version, title, severity, status, asset_id"),
        where="lower(concat_ws(' ', a.rule_id, a.title, a.severity, a.status, s.external_id, s.name)) LIKE ANY(:p)"),
    "finding": _FINDING.format(
        src=_recent("vulnerability_findings", "status, match_basis, vulnerability_id, asset_id"),
        where="lower(concat_ws(' ', v.external_id, v.title, v.vendor, v.product, f.status, s.external_id, s.name)) LIKE ANY(:p)"),
    "incident": """
        SELECT i.id, i.status, i.severity, concat_ws(' ', i.title, i.status, i.severity) AS hay
        FROM incidents i
        WHERE lower(concat_ws(' ', i.title, i.status, i.severity)) LIKE ANY(:p)
        ORDER BY i.created_at DESC, i.id LIMIT :n""",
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
# Events are too many to scan, and under row-level security PostgreSQL cannot use the full-text index for a word match
# (the operator is not leakproof, so the tenant filter runs first). So events are found in two bounded ways: by whole
# words among the newest EVENT_WORD_WINDOW events, and, across all time, by the assets the question matched (an
# ordinary index). :w is the question's words as one quoted, or-joined search string; :assets are ids the asset query
# just returned, never caller input.
EVENT_WORD_WINDOW = 20_000
_EVENT_COLS = "e.id, e.source, e.event_class, e.outcome, e.severity, e.observed_at, e.asset_id, e.event_id, e.attributes"
_EVENT = """
    SELECT e.id, e.source, e.event_class, e.outcome, e.severity, e.observed_at, s.external_id AS asset,
           concat_ws(' ', e.source, e.event_class, e.outcome, e.severity, s.external_id, e.event_id, e.attributes::text) AS hay
    FROM {src} e JOIN assets s ON s.id = e.asset_id """
EVENTS_BY_WORD = (f"WITH recent AS MATERIALIZED (SELECT {_EVENT_COLS}, e.search FROM events e "
                  f"ORDER BY e.observed_at DESC, e.id LIMIT {EVENT_WORD_WINDOW})" + _EVENT.format(src="recent")
                  + "WHERE e.search @@ websearch_to_tsquery('simple', :w) ORDER BY e.observed_at DESC, e.id LIMIT :n")
EVENTS_BY_ASSET = (_EVENT.format(src="events")
                   + "WHERE e.asset_id = ANY(CAST(:assets AS uuid[])) ORDER BY e.observed_at DESC, e.id LIMIT :n")
# Across all time, through ordinary indexes. :ids are words of the question as typed, in lower and in upper case;
# :assets and :vulns are ids the asset and advisory queries just returned, never caller input.
ASSET_BY_ID = _ASSET.format(src="assets", where="s.external_id = ANY(:ids)")
ALERTS_BY_ASSET = _ALERT.format(src="alerts", where="a.asset_id = ANY(CAST(:assets AS uuid[]))")
FINDINGS_BY_ASSET = _FINDING.format(src="vulnerability_findings", where="f.asset_id = ANY(CAST(:assets AS uuid[]))")
FINDINGS_BY_ADVISORY = _FINDING.format(src="vulnerability_findings", where="f.vulnerability_id = ANY(CAST(:vulns AS uuid[]))")
# Shared reference data, not tenant data. Matched only on an exact identifier from the question (indexed), never by words.
ADVISORY = """
    SELECT v.id, v.external_id, v.namespace, v.kev_listed, v.cvss_score, v.external_id AS hay
    FROM vulnerabilities v WHERE v.external_id = ANY(:ids) ORDER BY v.external_id LIMIT :n"""
MAX_DEPENDENTS_LISTED = 10
KIND_ORDER = {k: i for i, k in enumerate(("incident", "alert", "finding", "asset", "dependency", "advisory", "control", "obligation",
                                          "evidence", "event"))}
OWN_ID = {"asset": "external_id", "alert": "rule_id", "finding": "vulnerability", "control": "control_ref",
          "obligation": "obligation_ref"}   # the field that names the record itself
# An alert is one rule on one asset and a finding one advisory on one asset: two of them on different assets are not
# records of the same thing, and their differing status is not a conflict (since claim check structured-2).
ALSO_NAMES = {"alert": "asset", "finding": "asset"}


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


def _all_terms(question: str) -> list[str]:
    seen: list[str] = []
    for t in _TOKEN.findall(question.lower()):
        if (len(t) >= 3 or any(c.isdigit() for c in t)) and t not in STOPWORDS and t not in seen:
            seen.append(t)
    return seen


def terms_of(question: str) -> list[str]:
    """Search terms: lower-case words and identifiers, without filler words, in first-seen order, at most MAX_TERMS."""
    return _all_terms(question)[:MAX_TERMS]


def terms_not_searched(question: str) -> int:
    """How many further terms the question holds beyond the ones searched. Said in the answer, never passed over."""
    return max(0, len(_all_terms(question)) - MAX_TERMS)


def _data(kind: str, r: dict[str, Any]) -> dict[str, Any]:
    d = {k: (float(v) if k == "cvss_score" else v) for k, v in r.items() if k not in ("id", "hay") and v is not None}
    for k in ("observed_at", "collected_at"):
        if k in d:
            d[k] = d[k].isoformat()
    return d


def _dependencies(conn: Connection, named_assets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """For each asset the question names: the services that rely on it, directly or through other services,
    according to declared dependencies. Read from PostgreSQL on the tenant connection, like every network measure."""
    if not named_assets:
        return [], False
    try:
        snap = snapshot.load(conn, max_nodes=snapshot.MAX_NODES, max_edges=snapshot.MAX_EDGES)
    except snapshot.SnapshotTooLarge:
        return [], True
    dependents: dict[str, list[str]] = {}
    for src, dst, _ in snap.edges:                       # src relies on dst
        dependents.setdefault(dst, []).append(src)
    out = []
    for p in named_assets:
        start = p["id"].split(":", 1)[1]
        if start not in snap.nodes:
            continue
        seen: set[str] = set()
        stack = [start]
        while stack:
            for d in dependents.get(stack.pop(), ()):
                if d not in seen:
                    seen.add(d)
                    stack.append(d)
        names = sorted(str(snap.nodes[n]["external_id"]) for n in seen if snap.nodes[n]["kind"] == "service")
        out.append({"id": f"dependency:{start}", "kind": "dependency", "matched_terms": p["matched_terms"], "score": p["score"],
                    "named_by_question": True,
                    "data": {"asset": p["data"]["external_id"], "services_count": len(names),
                             "services": ", ".join(names[:MAX_DEPENDENTS_LISTED]) or "none",
                             "listed": min(len(names), MAX_DEPENDENTS_LISTED)}})
    return out, False


def retrieve(conn: Connection, question: str) -> dict[str, Any]:
    terms = terms_of(question)
    if not terms:
        return {"terms": [], "unmatched_terms": [], "passages": [], "candidates_limited": []}
    # "_" is one of the characters a term may hold and is LIKE's any-character sign: escape it, or "web_01" also matches
    # "web-01" and "webx01" and fills the candidate limit with them.
    patterns = ["%" + t.replace("_", "\\_") + "%" for t in terms]
    found: list[dict[str, Any]] = []
    limited: list[str] = []
    seen: set[tuple[str, Any]] = set()
    # Identifiers in the question, as advisories write them (upper case). Words are never matched against reference data.
    ids = [t.upper() for t in terms if "-" in t and any(c.isdigit() for c in t)]
    advisories = rows(conn, ADVISORY, ids=ids, n=PER_SOURCE) if ids else []
    typed = {m.group(0) for m in _TOKEN_ANY_CASE.finditer(question)}
    exact = sorted(set(terms) | {t for t in typed if t.lower() in terms} | {t.upper() for t in terms})

    def results() -> Any:
        asset_ids: list[str] = []
        for kind, sql in SOURCES.items():
            got = rows(conn, sql, p=patterns, n=PER_SOURCE)
            if kind == "asset":
                by_id = rows(conn, ASSET_BY_ID, ids=exact, n=PER_SOURCE)
                yield kind, by_id
                asset_ids = sorted({str(r["id"]) for r in got + by_id})
            yield kind, got
        if asset_ids:
            yield "alert", rows(conn, ALERTS_BY_ASSET, assets=asset_ids, n=PER_SOURCE)
            yield "finding", rows(conn, FINDINGS_BY_ASSET, assets=asset_ids, n=PER_SOURCE)
        if advisories:
            yield "finding", rows(conn, FINDINGS_BY_ADVISORY, vulns=[str(a["id"]) for a in advisories], n=PER_SOURCE)
        yield "event", rows(conn, EVENTS_BY_WORD, w=" or ".join(f'"{t}"' for t in terms), n=PER_SOURCE)
        if asset_ids:
            yield "event", rows(conn, EVENTS_BY_ASSET, assets=asset_ids, n=PER_SOURCE)

    for kind, got in results():
        if len(got) == PER_SOURCE and kind not in limited:
            limited.append(kind)
        for r in got:
            if (kind, r["id"]) in seen:
                continue
            seen.add((kind, r["id"]))
            hay = (r["hay"] or "").lower()
            matched = [t for t in terms if t in hay]
            if matched:
                # A record named exactly by a word of the question ranks above one that merely mentions it.
                named = str(r.get(OWN_ID.get(kind, ""), "")).lower() in terms
                found.append({"id": f"{kind}:{r['id']}", "kind": kind, "matched_terms": matched,
                              "score": len(matched) + (1 if named else 0), "named_by_question": named, "data": _data(kind, r)})
    for r in advisories:
        found.append({"id": f"advisory:{r['id']}", "kind": "advisory", "matched_terms": [r["external_id"].lower()], "score": 2,
                      "named_by_question": True, "data": _data("advisory", r)})
    deps, too_large = _dependencies(conn, [p for p in found if p["kind"] == "asset" and p["named_by_question"]])
    found += deps
    if too_large:
        limited.append("dependency (network over the request limit; not read)")
    passages = select(found)
    hit = {t for p in passages for t in p["matched_terms"]}
    return {"terms": terms, "unmatched_terms": [t for t in terms if t not in hit], "passages": passages,
            "event_word_window": EVENT_WORD_WINDOW, "record_word_window": RECORD_WORD_WINDOW,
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


def check_facts(output: AgentOutput, passages: list[dict[str, Any]]) -> list[str]:
    """Problems with the structured facts of an answer; empty when every claim passes.

    A claim must state at least one fact for every record it cites, and each fact must name a field that record
    has, the value that field holds, and the revision the provider was given. A citation the tenant may read but
    that supports nothing stated therefore fails. This checks agreement with the tenant's records, field by field;
    it does not check whether the records, or the sentence around the facts, are true."""
    seen = {p["id"]: gateway.evidence_view(p["id"], p["kind"], p["data"]) for p in passages}
    problems = []
    for i, c in enumerate(output.claims):
        if not c.assertions:
            problems.append(f"claim {i} states no checkable fact")
            continue
        backed = set()
        for a in c.assertions:
            rec = seen.get(a.evidence_id)
            if a.evidence_id not in c.evidence_ids or rec is None:
                problems.append(f"claim {i} states a fact about a record it does not cite")
            elif a.record_digest != rec["digest"]:
                problems.append(f"claim {i} rests on another revision of a record than the one retrieved")
            elif a.field not in rec["data"]:
                problems.append(f"claim {i} names a field its cited record does not have")
            elif str(rec["data"][a.field]) != str(a.value) or isinstance(rec["data"][a.field], bool) != isinstance(a.value, bool):
                problems.append(f"claim {i} states a value its cited record does not hold")
            else:
                backed.add(a.evidence_id)
        if any(e not in backed for e in c.evidence_ids if e in seen):
            problems.append(f"claim {i} cites a record that supports none of its stated facts")
    return list(dict.fromkeys(problems))


def conflicts_of(output: AgentOutput, passages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Retrieved records that name the same thing and disagree with a stated fact. Reported, never resolved."""
    by_id = {p["id"]: p for p in passages}
    out = []
    for i, c in enumerate(output.claims):
        for a in c.assertions:
            mine = by_id.get(a.evidence_id)
            own = OWN_ID.get(mine["kind"]) if mine else None
            if not own or a.field == own or own not in mine["data"]:
                continue
            also = ALSO_NAMES.get(mine["kind"])
            if a.field == also:
                continue
            for other in passages:
                if also and also in mine["data"] and also in other["data"] and other["data"][also] != mine["data"][also]:
                    continue
                if (other["id"] != mine["id"] and other["kind"] == mine["kind"] and other["data"].get(own) == mine["data"][own]
                        and a.field in other["data"] and str(other["data"][a.field]) != str(a.value)):
                    out.append({"claim": i, "field": a.field, "stated": a.value, "cited": mine["id"], "other_record": other["id"],
                                "other_value": other["data"][a.field]})
    return out


def answer(conn: Connection, tenant_id: str, actor_id: str, question: str, provider: Provider) -> dict[str, Any]:
    """Answer from retrieved records or abstain. Nothing is stored and nothing is acted on."""
    found = retrieve(conn, question)
    skipped = terms_not_searched(question)
    base = {"retrieval": {"method": RETRIEVAL_VERSION, "terms": found["terms"], "unmatched_terms": found["unmatched_terms"],
                          "terms_not_searched": skipped,
                          "matching_records": found.get("matching_records", 0), "passages_used": len(found["passages"]),
                          "candidates_limited": found["candidates_limited"],
                          "event_word_window": found.get("event_word_window", EVENT_WORD_WINDOW),
                          "record_word_window": RECORD_WORD_WINDOW},
            "passages": found["passages"], "provider": provider.name, "model": provider.model, "claims": [],
            "note": "Matching is by words in the question, over assets, alerts, findings, incidents, controls, obligations, evidence and "
                    "events of this tenant, plus loaded advisories and declared dependencies when the question names one. "
                    "Events are matched by whole words among the newest "
                    f"{EVENT_WORD_WINDOW:,} only, and across all time for an asset the question names. "
                    f"Assets, alerts and findings are matched by words among the newest {RECORD_WORD_WINDOW:,} of each; an older one "
                    "is found by an asset's exact identifier, or through the asset or advisory it belongs to. "
                    "An answer lists what matching records say. It is not a conclusion and nothing acts on it."}

    def abstain(reason: str, problems: list[str] | None = None) -> dict[str, Any]:
        return {"status": "abstained", "reason": reason, "problems": problems or [], **base}

    if not found["terms"]:
        return abstain("The question has no searchable words.")
    if not found["passages"]:
        return abstain("No record of this tenant matches the words in the question." if not skipped else
                       f"No record of this tenant matches the first {MAX_TERMS} words of the question; {skipped} further "
                       "word(s) were not searched. Ask a shorter question.")
    ids = [p["id"] for p in found["passages"]]
    req = AgentRequest(tenant_id=tenant_id, request_id=str(uuid.uuid4()), actor_id=actor_id, task_type="grounded_answer",
                       question=question, allowed_read_scope=ids, evidence_ids=ids,
                       evidence=[EvidenceItem(id=p["id"], kind=p["kind"], data=p["data"]) for p in found["passages"]])
    result = gateway.run(req, provider)
    if result.status != "completed" or result.output is None:
        return abstain("The answer step did not return a usable result.", result.problems)
    if not result.output.claims:
        return abstain("The answer step made no statement about the matching records.")
    problems = check_support(result.output, found["passages"]) + check_facts(result.output, found["passages"])
    if problems:
        return abstain("The answer failed the citation check and is withheld.", problems)
    conflicts = conflicts_of(result.output, found["passages"])
    disputed = {c["claim"] for c in conflicts}
    return {"status": "answered", "reason": None, "problems": [], **base, "claim_check": CLAIM_CHECK_VERSION, "conflicts": conflicts,
            "claims": [{"text": c.text, "citations": c.evidence_ids, "conflicting_evidence": i in disputed,
                        "checked_facts": [{"record": a.evidence_id, "field": a.field, "value": a.value} for a in c.assertions]}
                       for i, c in enumerate(result.output.claims)],
            "uncertainties": result.output.uncertainties}
