"""AI data security: document access checked before retrieval and again before rendering, and memory as
reviewed, expiring, append-only revisions.

The platform holds references, versions and digests, never a document body or a memory text. Three rules hold
throughout: a refusal looks the same whether the document is unknown, revoked or not permitted (no existence or
count is disclosed to the caller); a memory write is a proposal until a second person approves it; and nothing
in memory is read by the authorization function (``decide.py``), so memory cannot change what an agent may do.
"""
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Connection

from packages.aigov import decide as D
from packages.aigov.contracts import DocumentImport, MemoryProposalIn, MemoryRollbackIn, RetrievalCheckIn
from packages.aigov.service import AiError
from packages.core.audit import audit
from packages.core.db import execute, jdump, one, rows, scalar
from packages.core.outbox import enqueue_projection

DATA_POLICY_VERSION = "ai-data-2026.12.1"
NOT_AVAILABLE = "not_available"            # the only reason a caller ever sees


def _need_mode(mode: str) -> None:
    if mode not in ("SHADOW", "LOCAL_ENFORCE"):
        raise AiError(409, "gateway_observe_only", "The AI gateway is in OBSERVE mode: retrieval and memory requests are not evaluated.")


# ---- documents ---------------------------------------------------------------------------------------
def import_documents(conn: Connection, tenant_id: str, actor_id: str | None, data: DocumentImport) -> dict[str, Any]:
    for d in data.documents:
        execute(conn, """INSERT INTO ai_documents (tenant_id, external_id, doc_version, source_ref, trust_label, classification,
                           allowed_agents, content_sha256, data_label)
                         VALUES (:t, :e, :v, :s, :tr, :c, CAST(:a AS jsonb), :h, :l)
                         ON CONFLICT (tenant_id, external_id, doc_version) DO UPDATE SET source_ref = EXCLUDED.source_ref,
                           trust_label = EXCLUDED.trust_label, classification = EXCLUDED.classification,
                           allowed_agents = EXCLUDED.allowed_agents, content_sha256 = EXCLUDED.content_sha256,
                           data_label = EXCLUDED.data_label, updated_at = clock_timestamp(), version = ai_documents.version + 1""",
                t=tenant_id, e=d.external_id, v=d.doc_version, s=d.source_ref, tr=d.trust_label, c=d.classification,
                a=jdump(sorted(set(d.allowed_agents))), h=d.content_sha256, l=data.data_label)
        _document_revision(conn, tenant_id, d.external_id, actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.documents.import", object_type="ai_document",
          reason=f"{len(data.documents)} document versions")
    if data.documents:
        enqueue_projection(conn, tenant_id)
    return {"documents": len(data.documents)}


def revoke_document(conn: Connection, tenant_id: str, actor_id: str | None, external_id: str) -> dict[str, Any]:
    n = len(rows(conn, """UPDATE ai_documents SET status = 'revoked', revoked_at = clock_timestamp(), updated_at = clock_timestamp(),
                            version = version + 1 WHERE external_id = :e AND status = 'active' RETURNING id""", e=external_id))
    _document_revision(conn, tenant_id, external_id, actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.document.revoke", object_type="ai_document", object_id=external_id,
          reason=f"{n} version(s) revoked; takes effect on the next check, including a render of an earlier retrieval")
    if n:
        enqueue_projection(conn, tenant_id)
    return {"external_id": external_id, "revoked_versions": n}


# Access rule and labels only. The same shape as the backfill in migration 0027.
DOCUMENT_STATE = """jsonb_build_object('source_ref', d.source_ref, 'trust_label', d.trust_label, 'classification', d.classification,
  'allowed_agents', d.allowed_agents, 'content_sha256', d.content_sha256, 'status', d.status)"""
CHECK_WINDOW = 2000     # the newest retrieval checks looked through for one document's history


def _document_revision(conn: Connection, tenant_id: str, external_id: str, actor_id: str | None) -> None:
    """Append the present access rule of each version of the document whose rule differs from its last revision.
    Dated by this server; earlier rows are never changed."""
    execute(conn, f"""
        INSERT INTO ai_document_revisions (tenant_id, document_id, external_id, doc_version, change, state, changed_by)
        SELECT :t, d.id, d.external_id, d.doc_version,
               CASE WHEN last.state IS NULL THEN 'recorded'
                    WHEN d.status = 'revoked' AND last.state->>'status' <> 'revoked' THEN 'revoked' ELSE 'changed' END,
               now_state.state, CAST(:u AS uuid)
        FROM ai_documents d
        CROSS JOIN LATERAL (SELECT {DOCUMENT_STATE} AS state) now_state
        LEFT JOIN LATERAL (SELECT r.state FROM ai_document_revisions r WHERE r.document_id = d.id ORDER BY r.seq DESC LIMIT 1) last ON true
        WHERE d.external_id = :e AND now_state.state IS DISTINCT FROM last.state
        ORDER BY d.created_at, d.doc_version""", t=tenant_id, e=external_id, u=actor_id)


def document_history(conn: Connection, external_id: str) -> dict[str, Any] | None:
    """How a document's access rule changed, and the recorded checks that named it. For people who review access:
    it shows the stored reason of a refusal, which the caller of a check never sees."""
    revisions = rows(conn, """SELECT doc_version, change, state, effective_from, changed_by, document_id FROM ai_document_revisions
                              WHERE external_id = :e ORDER BY seq LIMIT 500""", e=external_id)
    if not revisions:
        return None
    last: dict[str, dict[str, Any]] = {}
    for r in revisions:
        prev = last.get(str(r["document_id"]))
        r["changed_fields"] = [] if prev is None else sorted(k for k in r["state"] if r["state"][k] != prev.get(k))
        last[str(r.pop("document_id"))] = r["state"]
    recent = rows(conn, """SELECT id, request_id, phase, agent_ref, delegation_ref, mode, checked_at, permitted, withheld
                           FROM (SELECT * FROM ai_retrieval_checks ORDER BY checked_at DESC, id DESC LIMIT :w) c
                           ORDER BY checked_at, id""", w=CHECK_WINDOW + 1)
    complete = len(recent) <= CHECK_WINDOW
    checks = []
    for c in recent[-CHECK_WINDOW:]:
        ok = next((p for p in c["permitted"] if p.get("external_id") == external_id), None)
        no = next((w for w in c["withheld"] if w.get("document_ref") == external_id), None)
        if ok or no:
            checks.append({"check_id": str(c["id"]), "request_id": c["request_id"], "phase": c["phase"], "agent_ref": c["agent_ref"],
                           "delegation_ref": c["delegation_ref"], "mode": c["mode"], "checked_at": c["checked_at"],
                           "outcome": "permitted" if ok else "withheld", "doc_version": ok["doc_version"] if ok else None,
                           "stored_reason": None if ok else no.get("reason")})
    return {"external_id": external_id, "revisions": revisions, "checks": checks,
            "checks_examined": min(len(recent), CHECK_WINDOW), "checks_complete": complete,
            "note": "A check records that access was asked for and what the answer was. It is not a record that a document was "
                    "read: this platform holds no document text and serves none. Revisions are dated by when the change was "
                    "recorded here." + ("" if complete else f" Only the newest {CHECK_WINDOW} checks were looked through; "
                                        "an older check naming this document is not shown.")}


def _judge(conn: Connection, agent: dict[str, Any] | None, ceiling: str | None, ref: str) -> tuple[dict[str, Any] | None, str]:
    """The newest active version of one document, if this agent may read it now. Second value: the internal reason."""
    doc = one(conn, """SELECT external_id, doc_version, source_ref, trust_label, classification, allowed_agents, status
                       FROM ai_documents WHERE external_id = :e
                       ORDER BY (status = 'active') DESC, created_at DESC, doc_version DESC LIMIT 1""", e=ref)
    if doc is None:
        return None, "unknown_document"
    if doc["status"] != "active":
        return None, "document_revoked"
    if agent is None:
        return None, "agent_not_eligible"
    if agent["external_id"] not in doc["allowed_agents"]:
        return None, "agent_not_permitted"
    if doc["classification"] is None:
        return None, "classification_unknown"
    if ceiling is None or D.CLASS_RANK[doc["classification"]] > D.CLASS_RANK[ceiling]:
        return None, "above_delegation_ceiling"
    return {k: doc[k] for k in ("external_id", "doc_version", "source_ref", "trust_label", "classification")}, "permitted"


def _context(conn: Connection, agent_ref: str, delegation_ref: str | None, now: datetime) -> tuple[dict[str, Any] | None, str | None]:
    agent = one(conn, "SELECT external_id, status, approval_state FROM ai_agents WHERE external_id = :a", a=agent_ref)
    if agent and (agent["status"] != "active" or agent["approval_state"] != "approved"):
        agent = None
    grant = one(conn, """SELECT d.classification_ceiling FROM ai_delegations d JOIN ai_agents g ON g.id = d.agent_id
                         WHERE d.external_id = :d AND g.external_id = :a AND d.revoked_at IS NULL AND d.starts_at <= :now AND d.expires_at > :now""",
                d=delegation_ref, a=agent_ref, now=now) if delegation_ref else None
    return agent, grant["classification_ceiling"] if grant else None


def _record(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, phase: str, parent: str | None, request_id: str,
            agent_ref: str, delegation_ref: str | None, run_ref: str | None, permitted: list[dict[str, Any]],
            withheld: list[dict[str, str]], now: datetime) -> dict[str, Any]:
    check_id = scalar(conn, """INSERT INTO ai_retrieval_checks (tenant_id, request_id, phase, parent_id, agent_ref, delegation_ref, run_ref,
                                 permitted, withheld, mode, policy_version, checked_at, requested_by)
                               VALUES (:t, :r, :ph, :p, :a, :d, :run, CAST(:ok AS jsonb), CAST(:no AS jsonb), :m, :pv, :now, :by) RETURNING id""",
                      t=tenant_id, r=request_id, ph=phase, p=parent, a=agent_ref, d=delegation_ref, run=run_ref, ok=jdump(permitted),
                      no=jdump(withheld), m=mode, pv=DATA_POLICY_VERSION, now=now, by=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"ai.retrieval.{phase}", object_type="ai_retrieval_check", object_id=str(check_id),
          decision="allow" if permitted else "deny", reason=f"{len(permitted)} permitted, {len(withheld)} withheld",
          policy_version=DATA_POLICY_VERSION)
    # The caller learns which of its own references it may use, and one uniform reason for the rest.
    return {"check_id": str(check_id), "phase": phase, "permitted": permitted,
            "withheld": [{"document_ref": w["document_ref"], "reason": NOT_AVAILABLE} for w in withheld],
            "policy_version": DATA_POLICY_VERSION, "mode": mode,
            "what_happened": "checked; this platform holds no document text and returned none"}


def check_retrieval(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, r: RetrievalCheckIn,
                    now: datetime | None = None) -> dict[str, Any]:
    """Before retrieval: which of the named documents this agent may read now, at which version."""
    _need_mode(mode)
    now = now or datetime.now(UTC)
    agent, ceiling = _context(conn, r.agent_ref, r.delegation_ref, now)
    ok, no = [], []
    for ref in dict.fromkeys(r.document_refs):
        doc, why = _judge(conn, agent, ceiling, ref)
        if doc:
            ok.append(doc)
        else:
            no.append({"document_ref": ref, "reason": why})
    return _record(conn, tenant_id, actor_id, mode, "retrieve", None, r.request_id, r.agent_ref, r.delegation_ref, r.run_id, ok, no, now)


def check_render(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, check_id: str,
                 now: datetime | None = None) -> dict[str, Any]:
    """Before results are shown: the same check again. A document revoked, re-versioned or closed to the agent since
    the retrieval is withheld now, whatever the earlier answer was."""
    _need_mode(mode)
    now = now or datetime.now(UTC)
    first = one(conn, "SELECT * FROM ai_retrieval_checks WHERE id::text = :i AND phase = 'retrieve'", i=check_id)
    if first is None:
        raise AiError(404, "not_found", "Retrieval check not found.")
    agent, ceiling = _context(conn, first["agent_ref"], first["delegation_ref"], now)
    ok, no = [], []
    for was in first["permitted"]:
        doc, why = _judge(conn, agent, ceiling, was["external_id"])
        if doc and doc["doc_version"] != was["doc_version"]:
            doc, why = None, "version_changed_since_retrieval"
        if doc:
            ok.append(doc)
        else:
            no.append({"document_ref": was["external_id"], "reason": why})
    return _record(conn, tenant_id, actor_id, mode, "render", str(first["id"]), first["request_id"], first["agent_ref"],
                   first["delegation_ref"], first["run_ref"], ok, no, now)


# ---- memory -------------------------------------------------------------------------------------------
_ENTRY = "subject_ref = :s AND task_ref = :t AND memory_key = :k"


def propose_memory(conn: Connection, tenant_id: str, actor_id: str | None, mode: str, p: MemoryProposalIn,
                   now: datetime | None = None) -> dict[str, Any]:
    """Record a proposed revision. It is not readable until a second person approves it."""
    _need_mode(mode)
    now = now or datetime.now(UTC)
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-memory:{tenant_id}:{p.subject_ref}:{p.task_ref}:{p.memory_key}")
    n = (scalar(conn, f"SELECT max(revision_no) FROM ai_memory_revisions WHERE {_ENTRY}", s=p.subject_ref, t=p.task_ref, k=p.memory_key) or 0) + 1  # noqa: S608
    row = one(conn, """INSERT INTO ai_memory_revisions (tenant_id, subject_ref, task_ref, memory_key, revision_no, kind, content_sha256,
                         agent_ref, run_ref, source_kind, source_refs, proposed_by, expires_at, data_label)
                       VALUES (:tn, :s, :t, :k, :n, :kind, :h, :a, :run, :sk, CAST(:sr AS jsonb), :by, :exp, :l)
                       RETURNING id, revision_no, status, expires_at""",
              tn=tenant_id, s=p.subject_ref, t=p.task_ref, k=p.memory_key, n=n, kind=p.kind, h=p.content_sha256, a=p.agent_ref,
              run=p.run_id, sk=p.source_kind, sr=jdump(sorted(set(p.source_refs))), by=actor_id, exp=now + timedelta(days=p.ttl_days),
              l=p.data_label)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.memory.propose", object_type="ai_memory_revision", object_id=str(row["id"]),
          reason=f"revision {n} proposed; not readable until reviewed")
    return {**row, "provenance": provenance(conn, p.source_kind, sorted(set(p.source_refs))),
            "what_happened": "recorded as a proposal; nothing was written to any memory an agent can read"}


def provenance(conn: Connection, source_kind: str, source_refs: list[str]) -> dict[str, Any]:
    """Whether a revision's stated sources are on record and trusted now. A statement about records, not about truth."""
    if source_kind == "person":
        return {"state": "stated_by_a_person", "trusted": True, "detail": []}
    if source_kind != "document" or not source_refs:
        return {"state": "no_trusted_source", "trusted": False,
                "detail": [{"reason": "an agent's inference or a tool result has no source this platform can check"}]}
    detail = []
    for ref in source_refs:
        d = one(conn, """SELECT trust_label, status FROM ai_documents WHERE external_id = :e
                         ORDER BY (status = 'active') DESC, created_at DESC LIMIT 1""", e=ref)
        detail.append({"document_ref": ref, "state": "unknown_document" if d is None else "revoked" if d["status"] != "active" else d["trust_label"]})
    ok = all(x["state"] == "trusted" for x in detail)
    return {"state": "trusted_documents" if ok else "untrusted_or_missing_source", "trusted": ok, "detail": detail}


def review_memory(conn: Connection, tenant_id: str, actor_id: str, revision_id: str, decision: str, expected_version: int) -> dict[str, Any]:
    # Locked, so a second decision made at the same moment reads the first one's result and is refused.
    r = one(conn, "SELECT * FROM ai_memory_revisions WHERE id::text = :i FOR UPDATE", i=revision_id)
    if r is None:
        raise AiError(404, "not_found", "Memory revision not found.")
    if decision == "revoke":
        if r["status"] != "approved":
            raise AiError(409, "not_approved", "Only an approved revision can be revoked.")
        new = "revoked"
    else:
        if r["status"] != "proposed":
            raise AiError(409, "already_decided", "This proposal has already been decided.")
        if r["proposed_by"] is not None and str(r["proposed_by"]) == str(actor_id):
            raise AiError(403, "self_review", "The person who submitted a memory proposal cannot review it.")
        new = "approved" if decision == "approve" else "rejected"
    done = one(conn, """UPDATE ai_memory_revisions SET status = :s, reviewed_by = CASE WHEN :s = 'revoked' THEN reviewed_by ELSE :u END,
                          reviewed_at = now(), updated_at = now(), version = version + 1
                        WHERE id = :i AND version = :v RETURNING id, revision_no, status, version""",
               s=new, u=actor_id, i=r["id"], v=expected_version)
    if done is None:
        raise AiError(409, "conflict", "The revision changed since it was read.")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action=f"ai.memory.{new}", object_type="ai_memory_revision", object_id=str(r["id"]),
          reason=f"revision {r['revision_no']} {new}")
    return done


def rollback_memory(conn: Connection, tenant_id: str, actor_id: str, b: MemoryRollbackIn) -> dict[str, Any]:
    """Make an earlier approved revision current again by appending a copy of it. History is never rewritten."""
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-memory:{tenant_id}:{b.subject_ref}:{b.task_ref}:{b.memory_key}")
    old = one(conn, f"SELECT * FROM ai_memory_revisions WHERE {_ENTRY} AND revision_no = :n", s=b.subject_ref, t=b.task_ref,  # noqa: S608
              k=b.memory_key, n=b.to_revision)
    if old is None:
        raise AiError(404, "not_found", "Memory revision not found.")
    if old["status"] != "approved" or old["expires_at"] <= datetime.now(UTC):
        raise AiError(409, "not_restorable", "Only an approved, unexpired revision can be restored.")
    n = scalar(conn, f"SELECT max(revision_no) FROM ai_memory_revisions WHERE {_ENTRY}", s=b.subject_ref, t=b.task_ref, k=b.memory_key) + 1  # noqa: S608
    row = one(conn, """INSERT INTO ai_memory_revisions (tenant_id, subject_ref, task_ref, memory_key, revision_no, kind, content_sha256,
                         agent_ref, run_ref, source_kind, source_refs, status, rollback_of, reviewed_by, reviewed_at, expires_at, data_label)
                       VALUES (:tn, :s, :t, :k, :n, :kind, :h, :a, :run, :sk, CAST(:sr AS jsonb), 'approved', :of, :u, now(), :exp, :l)
                       RETURNING id, revision_no, status, rollback_of""",
              tn=tenant_id, s=old["subject_ref"], t=old["task_ref"], k=old["memory_key"], n=n, kind=old["kind"], h=old["content_sha256"],
              a=old["agent_ref"], run=old["run_ref"], sk=old["source_kind"], sr=jdump(old["source_refs"]), of=old["revision_no"], u=actor_id,
              exp=old["expires_at"], l=old["data_label"])
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="ai.memory.restore", object_type="ai_memory_revision", object_id=str(row["id"]),
          reason=f"revision {n} restores revision {old['revision_no']}")
    return row


def read_memory(conn: Connection, subject_ref: str, task_ref: str, now: datetime | None = None) -> dict[str, Any]:
    """What an agent working on this subject and task may be given: per key, the newest revision, and only if it is
    approved, unexpired and none of its source documents has been revoked. A newer proposal hides nothing and shows nothing."""
    now = now or datetime.now(UTC)
    latest = rows(conn, """SELECT DISTINCT ON (memory_key) id, memory_key, revision_no, kind, content_sha256, source_kind, source_refs, status,
                                  expires_at, rollback_of FROM ai_memory_revisions
                           WHERE subject_ref = :s AND task_ref = :t AND status IN ('approved','revoked')
                           ORDER BY memory_key, revision_no DESC LIMIT 500""", s=subject_ref, t=task_ref)
    items = []
    for r in latest:
        if r["status"] != "approved" or r["expires_at"] <= now:
            continue                                                       # revoked or expired: not replaced by an older one silently
        prov = provenance(conn, r["source_kind"], r["source_refs"])
        if any(x.get("state") == "revoked" for x in prov["detail"]):
            continue
        keep = ("memory_key", "revision_no", "kind", "content_sha256", "expires_at", "rollback_of")
        items.append({k: r[k] for k in keep} | {"provenance": prov["state"]})
    return {"subject_ref": subject_ref, "task_ref": task_ref, "items": items,
            "note": "Digests and references only. Scoped to this subject and task; nothing from another scope is read."}
