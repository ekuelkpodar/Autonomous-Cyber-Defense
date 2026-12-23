"""Machine credentials and signed AI event batches (owner decision D-13).

A collector holds an Ed25519 private key; a tenant administrator registers the public key here. A batch is accepted
from a machine only with a signature made over the tenant, the credential, the stated sending time and the digest of
the exact bytes sent. The private key never reaches this service.

What a valid signature says: the batch was signed with the private key that belongs to the registered public key, and
the bytes were not changed after signing. It says nothing about whether the events are true, who holds the key today,
or whether the collector saw everything. A machine credential can do one thing: send AI events. It reads nothing.

Nothing that fails before the signature is checked is written to the audit log, so a caller without the key cannot
add entries to a tenant's log; such failures are counted only.

Agent runtimes (owner decision of 2026-12-22): a second kind of credential, ``agent_runtime``, signs a decision
request the same way, under its own message version, so a batch signature is never a decision signature. It is bound
to one agent and may ask decisions for that agent only. Its answer is the decision and nothing else: no stored
facts, no alert, no other record. What its signature says is as narrow as a collector's: the request was signed with
the registered key. It does not show that the agent is what it says it is or that it will respect the decision.
"""
import base64
import binascii
import hashlib
import json
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import ValidationError
from sqlalchemy import Connection

from packages.aigov import service
from packages.aigov.contracts import AiEventBatch, ProposalIn
from packages.core import storable, telemetry
from packages.core.audit import audit
from packages.core.db import execute, one, rows, scalar
from packages.policy.engine import POLICY_VERSION, authorize

MESSAGE_VERSION = "acip-ai-batch-v1"
WINDOW_SECONDS = 300
DECISION_MESSAGE_VERSION = "acip-ai-decision-v1"
MACHINE_ROLES = {"collector": "machine_collector", "agent_runtime": "machine_agent_runtime"}
PERMISSION = "ai.events.import_signed"
DECISION_PERMISSION = "ai.propose_signed"
KIND_NOTE = {"collector": "may send signed AI event batches and read nothing",
             "agent_runtime": "may ask decisions for the one agent it names; the answer is the decision only"}
HEADERS = {"tenant": "x-acip-tenant", "credential": "x-acip-credential", "sent_at": "x-acip-sent-at", "signature": "x-acip-signature"}
NOTE = ("A signature shows that a batch was signed with the private key belonging to a registered public key and was not "
        "changed afterwards. It does not show that the events are true or complete. Events a signed-in person imported "
        "are accepted as before and are shown as not signed. A signed decision request shows the same and no more: not "
        "that the agent is what it says it is, and not that it respects the decision.")
# Encodings of the Ed25519 points of small order, with the sign bit cleared (the list libsodium refuses). For such a
# "public key" a signature can be made without any private key, so one must never be registered.
SMALL_ORDER_KEYS = frozenset(bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))
# A revoked key that is still used is recorded once per credential in this period by each server process, not once per
# request: its holder, or anyone replaying one captured request, must not be able to fill the tenant's audit log.
REVOKED_NOTE_SECONDS = 3600.0
_revoked_noted: dict[str, float] = {}
_revoked_lock = threading.Lock()
_COLUMNS = "id, name, kind, agent_ref, algorithm, key_sha256, created_at, created_by, revoked_at, revoked_by"
# What a machine is told about a decision. The stored facts and the alert stay with people who may read the tenant.
DECISION_ANSWER = ("decision_id", "outcome", "reason_codes", "obligations", "policy_version", "mode", "what_happened", "decided_at",
                   "expires_at", "local_effect", "external_effect")


class MachineError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def message(tenant_id: str, credential_id: str, sent_at: str, body: bytes, version: str = MESSAGE_VERSION) -> bytes:
    """The exact bytes that are signed. ``sent_at`` is the text of the header, as sent. The first line says what the
    body is, so a signature made for a batch does not verify for a decision request."""
    return "\n".join([version, tenant_id, credential_id, sent_at, hashlib.sha256(body).hexdigest()]).encode()


def sign(private_key: Ed25519PrivateKey, tenant_id: str, credential_id: str, sent_at: str, body: bytes,
         version: str = MESSAGE_VERSION) -> dict[str, str]:
    """Headers for one request. Used by the local helper script and by tests; this service never holds a private key."""
    sig = private_key.sign(message(tenant_id, credential_id, sent_at, body, version))
    return {"X-ACIP-Tenant": tenant_id, "X-ACIP-Credential": credential_id, "X-ACIP-Sent-At": sent_at,
            "X-ACIP-Signature": base64.b64encode(sig).decode()}


def _public_key(text: str) -> tuple[Ed25519PublicKey, str]:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise MachineError(422, "invalid_public_key", "The public key must be the 32 raw bytes of an Ed25519 key, in base64.") from None
    if len(raw) != 32:
        raise MachineError(422, "invalid_public_key", "The public key must be the 32 raw bytes of an Ed25519 key, in base64.")
    if raw[:31] + bytes([raw[31] & 0x7F]) in SMALL_ORDER_KEYS:
        raise MachineError(422, "weak_public_key", "This is not a usable Ed25519 public key: anyone could sign for it. Make a new key pair.")
    try:
        return Ed25519PublicKey.from_public_bytes(raw), hashlib.sha256(raw).hexdigest()
    except ValueError:
        raise MachineError(422, "invalid_public_key", "The public key must be the 32 raw bytes of an Ed25519 key, in base64.") from None


def _shape(r: dict[str, Any]) -> dict[str, Any]:
    return {**r, "state": "revoked" if r["revoked_at"] else "active", "role": MACHINE_ROLES[r["kind"]]}


def credentials(conn: Connection) -> dict[str, Any]:
    items = rows(conn, f"""SELECT {_COLUMNS},
                             (SELECT count(*) FROM ai_event_batches b WHERE b.credential_id = c.id) AS batches,
                             (SELECT max(received_at) FROM ai_event_batches b WHERE b.credential_id = c.id) AS last_batch_at,
                             (SELECT count(*) FROM ai_decisions d WHERE d.machine_credential_id = c.id) AS decisions,
                             (SELECT max(decided_at) FROM ai_decisions d WHERE d.machine_credential_id = c.id) AS last_decision_at
                           FROM machine_credentials c ORDER BY created_at DESC, id LIMIT 200""")  # noqa: S608
    return {"items": [_shape(r) for r in items], "limit": 200, "note": NOTE, "message_version": MESSAGE_VERSION,
            "decision_message_version": DECISION_MESSAGE_VERSION, "kinds": KIND_NOTE, "window_seconds": WINDOW_SECONDS}


def register(conn: Connection, tenant_id: str, actor_id: str, name: str, public_key: str, kind: str = "collector",
             agent_ref: str | None = None) -> dict[str, Any]:
    if (kind == "agent_runtime") != (agent_ref is not None):
        raise MachineError(422, "invalid_credential", "An agent runtime credential names the one agent it is for; a collector names none.")
    _key, digest = _public_key(public_key)
    if agent_ref is not None and not scalar(conn, "SELECT 1 FROM ai_agents WHERE external_id = :e", e=agent_ref):
        raise MachineError(422, "unknown_agent", "No agent with this reference is in the AI inventory. Import the agent first.")
    if scalar(conn, "SELECT 1 FROM machine_credentials WHERE key_sha256 = :h", h=digest):
        raise MachineError(409, "key_already_registered", "This public key is already registered. Use one key pair per collector or agent runtime.")
    row = one(conn, f"""INSERT INTO machine_credentials (tenant_id, name, kind, agent_ref, algorithm, public_key, key_sha256, created_by)
                        VALUES (:t, :n, :kind, :a, 'ed25519', :k, :h, :u) RETURNING {_COLUMNS}""",  # noqa: S608
              t=tenant_id, n=name, kind=kind, a=agent_ref, k=public_key.strip(), h=digest, u=actor_id)
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="machine_credential.registered", object_type="machine_credential",
          object_id=str(row["id"]), reason=f"public key registered; it {KIND_NOTE[kind]}",
          after={"kind": kind, "key_sha256": digest, "agent_ref": agent_ref} if agent_ref else {"kind": kind, "key_sha256": digest})
    return _shape(row)


def revoke(conn: Connection, tenant_id: str, actor_id: str, credential_id: str) -> dict[str, Any]:
    row = one(conn, f"""UPDATE machine_credentials SET revoked_at = now(), revoked_by = :u
                        WHERE id = :i AND revoked_at IS NULL RETURNING {_COLUMNS}""", u=actor_id, i=credential_id)  # noqa: S608
    if row is None:
        if scalar(conn, "SELECT 1 FROM machine_credentials WHERE id = :i", i=credential_id):
            raise MachineError(409, "already_revoked", "This credential is already revoked.")
        raise MachineError(404, "not_found", "Machine credential not found.")
    audit(conn, tenant_id=tenant_id, actor_id=actor_id, action="machine_credential.revoked", object_type="machine_credential",
          object_id=credential_id, reason="requests signed with this key are refused from now on; what is already stored is kept")
    return _shape(row)


def batches(conn: Connection, limit: int = 50) -> dict[str, Any]:
    items = rows(conn, """SELECT b.id, b.received_at, b.sent_at, b.credential_id, c.name AS credential_name, b.body_sha256,
                                 b.message_version, b.events, b.accepted, b.duplicates, b.conflicts, b.quarantined
                          FROM ai_event_batches b JOIN machine_credentials c ON c.id = b.credential_id
                          ORDER BY b.received_at DESC, b.id LIMIT :n""", n=limit)
    return {"items": items, "limit": limit, "note": NOTE}


def _refuse(reason: str, kind: str = "ai_signed_batch") -> MachineError:
    # One answer for every failure before or at the signature check, so a caller learns nothing about which part was wrong.
    telemetry.count("acip.import.records", kind=kind, outcome=reason)
    return MachineError(401, "unauthenticated", "A valid batch signature is required." if kind == "ai_signed_batch"
                        else "A valid request signature is required.")


class Signed:
    """The four headers of one request, read and checked before the body is read or the database is touched."""

    def __init__(self, tenant_id: str, credential_id: str, signed_ids: tuple[str, str], sent_at: str, at: datetime, sig: bytes):
        self.tenant_id, self.credential_id, self.signed_ids = tenant_id, credential_id, signed_ids
        self.sent_at, self.at, self.sig = sent_at, at, sig


def parse_headers(headers: Any, now: datetime | None = None, kind: str = "ai_signed_batch") -> Signed:
    """Read the headers and check the stated time, or refuse. Nothing is read from the body or the database here.

    The two ids are used in their usual form to find the records, and exactly as sent in the signed message, so a
    signer that writes an id in capitals is not refused for it."""
    try:
        tenant_text, credential_text = headers.get(HEADERS["tenant"], ""), headers.get(HEADERS["credential"], "")
        if len(tenant_text) > 40 or len(credential_text) > 40:
            raise ValueError
        tenant_id, credential_id = str(uuid.UUID(tenant_text)), str(uuid.UUID(credential_text))
        sent_at = headers.get(HEADERS["sent_at"], "")
        sig = base64.b64decode(headers.get(HEADERS["signature"], ""), validate=True)
        if len(sig) != 64 or not 1 <= len(sent_at) <= 40:
            raise ValueError
        at = datetime.fromisoformat(sent_at)
    except (ValueError, binascii.Error):
        raise _refuse("malformed", kind) from None
    if at.tzinfo is None or abs((now or datetime.now(UTC)) - at) > timedelta(seconds=WINDOW_SECONDS):
        raise _refuse("outside_time_window", kind)
    return Signed(tenant_id, credential_id, (tenant_text, credential_text), sent_at, at, sig)


def _note_revoked(credential_id: str) -> bool:
    """Whether this use of a revoked key should be recorded now (at most once per period and process)."""
    now = time.monotonic()
    with _revoked_lock:
        last = _revoked_noted.get(credential_id)
        if last is not None and now - last < REVOKED_NOTE_SECONDS:
            return False
        _revoked_noted[credential_id] = now
        return True


def accept_batch(conn: Connection, signed: Signed, body: bytes) -> dict[str, Any]:
    """Check signature, revocation and repetition, in that order, then store the events through the usual import.
    The headers and the stated time were checked by ``parse_headers``.

    ``conn`` is the tenant connection for the tenant the caller named; the credential is looked up under RLS, so a
    credential of another tenant does not exist here."""
    tenant_id, credential_id, at = signed.tenant_id, signed.credential_id, signed.at
    cred = one(conn, "SELECT id, kind, public_key, revoked_at FROM machine_credentials WHERE id = :i", i=credential_id)
    if cred is None:
        raise _refuse("unknown_credential")
    key, _digest = _public_key(cred["public_key"])
    try:
        key.verify(signed.sig, message(*signed.signed_ids, signed.sent_at, body))
    except InvalidSignature:
        raise _refuse("bad_signature") from None
    # From here on the caller has shown it holds the private key, so refusals are recorded.
    body_sha = hashlib.sha256(body).hexdigest()
    role = MACHINE_ROLES[cred["kind"]]
    decision = authorize(role, PERMISSION)
    if cred["revoked_at"] is not None or not decision.allow:
        why = "credential revoked" if cred["revoked_at"] is not None else decision.reason
        if _note_revoked(credential_id):
            audit(conn, tenant_id=tenant_id, actor_id=credential_id, action="ai.events.import_signed", object_type="machine_credential",
                  object_id=credential_id, decision="deny", policy_version=POLICY_VERSION,
                  reason=f"{why}; further uses within {int(REVOKED_NOTE_SECONDS // 60)} minutes are counted, not recorded")
        telemetry.count("acip.import.records", kind="ai_signed_batch", outcome="revoked")
        return {"refused": MachineError(401, "unauthenticated", "A valid batch signature is required.")}
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-batch:{credential_id}:{body_sha}")
    seen = one(conn, "SELECT id, received_at FROM ai_event_batches WHERE credential_id = :c AND body_sha256 = :h", c=credential_id, h=body_sha)
    if seen is not None:
        telemetry.count("acip.import.records", kind="ai_signed_batch", outcome="repeated")
        raise MachineError(409, "batch_already_received", "This signed batch was already received and stored. Nothing was stored again.")
    try:
        batch = AiEventBatch.model_validate(json.loads(body))
    except (ValueError, ValidationError, RecursionError):
        raise MachineError(422, "invalid_batch", "The signed body is not a JSON object with an 'events' list within the batch limit.") from None
    batch_id = str(uuid.uuid4())
    counts = service.import_events(conn, tenant_id, None, batch.events, batch_id=batch_id, machine_id=credential_id)
    execute(conn, """INSERT INTO ai_event_batches (id, tenant_id, credential_id, message_version, body_sha256, sent_at, events,
                       accepted, duplicates, conflicts, quarantined)
                     VALUES (:i, :t, :c, :v, :h, :at, :n, :a, :d, :x, :q)""",
            i=batch_id, t=tenant_id, c=credential_id, v=MESSAGE_VERSION, h=body_sha, at=at, n=len(batch.events),
            a=counts["accepted"], d=counts["duplicates"], x=counts["conflicts"], q=counts["quarantined"])
    return {"batch_id": batch_id, "signed": True, **counts}


def accept_decision(conn: Connection, signed: Signed, body: bytes, mode: str) -> dict[str, Any]:
    """Check signature, revocation, role, repetition and the agent the credential is bound to, in that order, then
    evaluate the request as any other. The headers and the stated time were checked by ``parse_headers``.

    The answer holds the decision only. A refusal that was recorded is returned under ``refused``, not raised, so its
    audit entry is kept."""
    kind = "ai_signed_decision"
    tenant_id, credential_id = signed.tenant_id, signed.credential_id
    cred = one(conn, "SELECT id, kind, agent_ref, public_key, revoked_at FROM machine_credentials WHERE id = :i", i=credential_id)
    if cred is None:
        raise _refuse("unknown_credential", kind)
    key, _digest = _public_key(cred["public_key"])
    try:
        key.verify(signed.sig, message(*signed.signed_ids, signed.sent_at, body, DECISION_MESSAGE_VERSION))
    except InvalidSignature:
        raise _refuse("bad_signature", kind) from None
    # From here on the caller has shown it holds the private key, so refusals are recorded.
    decision = authorize(MACHINE_ROLES[cred["kind"]], DECISION_PERMISSION)
    if cred["revoked_at"] is not None or not decision.allow:
        why = "credential revoked" if cred["revoked_at"] is not None else decision.reason
        # Revoked and wrong-kind uses are throttled apart, so a revocation within the hour is still recorded.
        if _note_revoked(f"decision:{'revoked' if cred['revoked_at'] is not None else 'kind'}:{credential_id}"):
            audit(conn, tenant_id=tenant_id, actor_id=credential_id, action=DECISION_PERMISSION, object_type="machine_credential",
                  object_id=credential_id, decision="deny", policy_version=POLICY_VERSION,
                  reason=f"{why}; further uses within {int(REVOKED_NOTE_SECONDS // 60)} minutes are counted, not recorded")
        telemetry.count("acip.import.records", kind=kind, outcome="revoked")
        return {"refused": MachineError(401, "unauthenticated", "A valid request signature is required.")}
    sig_sha = hashlib.sha256(signed.sig).hexdigest()
    scalar(conn, "SELECT pg_advisory_xact_lock(hashtext(:k))", k=f"ai-signed-request:{credential_id}:{sig_sha}")
    if scalar(conn, "SELECT 1 FROM ai_decisions WHERE machine_credential_id = :c AND request_signature_sha256 = :h", c=credential_id, h=sig_sha):
        telemetry.count("acip.import.records", kind=kind, outcome="repeated")
        raise MachineError(409, "request_already_received", "This signed request was already decided. To ask again, sign it again "
                           "with the current time.")
    try:
        raw = json.loads(body)
        if storable.problem(raw):
            raise ValueError
        proposal = ProposalIn.model_validate(raw)
    except (ValueError, ValidationError, RecursionError):
        raise MachineError(422, "invalid_request", "The signed body is not a decision request.") from None
    if proposal.agent_ref != cred["agent_ref"]:
        # The key is valid and was used for an agent it is not registered for. Recorded, throttled like a revoked key.
        if _note_revoked(f"agent:{credential_id}"):
            audit(conn, tenant_id=tenant_id, actor_id=credential_id, action=DECISION_PERMISSION, object_type="machine_credential",
                  object_id=credential_id, decision="deny", policy_version=POLICY_VERSION,
                  reason="request names an agent this credential is not registered for; further uses within "
                         f"{int(REVOKED_NOTE_SECONDS // 60)} minutes are counted, not recorded")
        telemetry.count("acip.import.records", kind=kind, outcome="other_agent")
        return {"refused": MachineError(403, "agent_not_bound", "This credential is registered for another agent. Nothing was decided.")}
    out = service.evaluate(conn, tenant_id, None, mode, proposal, machine_id=credential_id, signature_sha256=sig_sha)
    review = out.get("review")
    return {**{k: out[k] for k in DECISION_ANSWER}, "signed": True,
            "review": {"id": review["id"], "status": review["status"], "expires_at": review["expires_at"]} if review else None}
