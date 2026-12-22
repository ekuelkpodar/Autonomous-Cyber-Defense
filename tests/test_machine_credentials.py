"""Machine credentials and signed AI event batches (D-13): one narrow role, nothing accepted without a valid signature."""
import base64
import inspect
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from apps.api.settings import get_settings
from packages.aigov import demo, machine
from packages.core.db import rows, scalar
from packages.policy.engine import PERMISSIONS, authorize

URL = "/api/v1/ai/events/signed-batches"


def public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def register(t, key, name="collector-1 (synthetic)"):
    r = t.post("/machine-credentials", {"name": name, "public_key": public(key)}, role="tenant_admin")
    assert r.status_code == 201, r.text
    return r.json()["id"]


def batch(t, prefix: str, n: int = 2) -> bytes:
    with t.conn() as c:
        ev = demo.events(demo.anchor(c))
    return json.dumps({"events": [{**e, "event_id": f"{prefix}-{i}"} for i, e in enumerate(ev[:n])]}).encode()


def send(t, key, cred, body, *, at=None, tenant=None, sent_body=None, **over):
    at = at or datetime.now(UTC).isoformat()
    h = {**machine.sign(key, tenant or t.id, cred, at, body), "Content-Type": "application/json", **over}
    return t.client.post(URL, content=body if sent_body is None else sent_body, headers=h)


def test_the_machine_role_can_do_one_thing_and_no_person_can_hold_it():
    assert [p for p, (_c, roles) in PERMISSIONS.items() if "machine_collector" in roles] == ["ai.events.import_signed"]
    assert PERMISSIONS["ai.events.import_signed"][1] == frozenset({"machine_collector"})
    assert not authorize("tenant_admin", "ai.events.import_signed").allow
    assert not authorize("machine_collector", "tenant.read").allow and not authorize("machine_collector", "events.import").allow
    # The module verifies and never signs on its own behalf: the only private-key use is the helper used by tests and the script.
    src = inspect.getsource(machine)
    assert src.count("private_key.sign(") == 1 and "generate(" not in src and "load_pem_private_key" not in src


@pytest.mark.security
def test_a_signed_batch_is_stored_once_and_marked_as_signed(tenant_a):
    key = Ed25519PrivateKey.generate()
    cred = register(tenant_a, key)
    body = batch(tenant_a, "sig")
    r = send(tenant_a, key, cred, body)
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["signed"] is True and out["accepted"] == 2 and set(out) == {"batch_id", "signed", "accepted", "duplicates", "conflicts", "quarantined"}
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_events WHERE batch_id = :b AND collector_id IS NULL", b=out["batch_id"]) == 2
        assert scalar(c, "SELECT actor_id::text FROM audit_log WHERE action = 'ai.events.import_signed' AND object_id = :b", b=out["batch_id"]) == cred
    # The same signed bytes again, even with a new time and signature, are not stored twice.
    again = send(tenant_a, key, cred, body)
    assert (again.status_code, again.json()["error"]["code"]) == (409, "batch_already_received")
    # A signer may write the ids in capitals: they are found in their usual form and verified as they were sent.
    upper = send(tenant_a, key, cred.upper(), batch(tenant_a, "caps", 1), tenant=tenant_a.id.upper())
    assert upper.status_code == 201 and upper.json()["accepted"] == 1
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_event_batches") == 2
    # An event a signed-in person imports stays accepted, and is not signed.
    assert tenant_a.post("/ai/events/batches", json.loads(batch(tenant_a, "byhand", 1))).json()["accepted"] == 1
    listed = tenant_a.get("/ai/events/signed-batches").json()
    assert (out["batch_id"], 2, 2, "collector-1 (synthetic)") in [(b["id"], b["events"], b["accepted"], b["credential_name"]) for b in listed["items"]]
    src = next(s for s in tenant_a.get("/ai/coverage").json()["sources"] if s["signed_events"])
    assert src["signed_events"] == 3 and src["events"] >= 4
    creds = tenant_a.get("/machine-credentials").json()
    assert creds["items"][0]["batches"] == 2 and creds["items"][0]["role"] == "machine_collector" and "public_key" not in creds["items"][0]
    assert "does not show that the events are true" in creds["note"]


@pytest.mark.security
def test_everything_else_is_refused_with_one_answer_and_writes_nothing(tenant_a, tenant_b):
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    cred = register(tenant_a, key)
    body = batch(tenant_a, "bad")
    now = datetime.now(UTC)
    with tenant_a.conn() as c:
        audit_before = scalar(c, "SELECT count(*) FROM audit_log")
    refused = [
        send(tenant_a, other, cred, body),                                             # signed with another key
        send(tenant_a, key, cred, body, sent_body=body.replace(b"bad-0", b"bad-9")),   # body changed after signing
        send(tenant_a, key, cred, body, at=(now - timedelta(minutes=6)).isoformat()),  # too old
        send(tenant_a, key, cred, body, at=(now + timedelta(minutes=6)).isoformat()),  # too far ahead
        send(tenant_a, key, cred, body, at=now.replace(tzinfo=None).isoformat()),      # a time without a zone
        send(tenant_a, key, cred, body, tenant=tenant_b.id),                           # the credential does not exist in the other tenant
        send(tenant_a, key, cred, body, **{"X-ACIP-Tenant": tenant_b.id}),             # signed for one tenant, sent to another
        send(tenant_a, key, cred, body, **{"X-ACIP-Sent-At": (now + timedelta(seconds=1)).isoformat()}),  # time changed after signing
        send(tenant_a, key, cred, body, **{"X-ACIP-Signature": "not base64"}),
        send(tenant_a, key, cred, body, **{"X-ACIP-Credential": "not-a-uuid"}),
        send(tenant_a, key, cred, body, **{"X-ACIP-Tenant": "{" + tenant_a.id + "}" + "x" * 40}),
        send(tenant_a, key, cred, body, **{"X-ACIP-Sent-At": "yesterday"}),
        tenant_a.client.post(URL, content=body),                                       # no headers at all
        tenant_a.client.post(URL, content=body, headers=tenant_a.h("tenant_admin")),   # a person's token is not a signature
    ]
    assert [(r.status_code, r.json()["error"]["code"], r.json()["error"]["message"]) for r in refused] == \
        [(401, "unauthenticated", "A valid batch signature is required.")] * len(refused)
    for t in (tenant_a, tenant_b):
        with t.conn() as c:
            assert scalar(c, "SELECT count(*) FROM ai_events WHERE event_id LIKE 'bad-%'") == 0
            assert scalar(c, "SELECT count(*) FROM ai_event_batches") == 0
    # None of these callers showed the key, so none of them could add to the audit log of either tenant.
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM audit_log") == audit_before
    with tenant_b.conn() as c:
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action LIKE 'ai.events%'") == 0
    # A correctly signed body that is not a batch is refused as such and stores nothing, however it is malformed.
    for bad in (b'{"events": "x"}', b"not json", b"[1, 2]", b"\xff\xfe", b"[" * 100_000, b'{"events": []}'):
        assert send(tenant_a, key, cred, bad).status_code == 422, bad[:20]
    # A signed batch holding a character no record could keep is refused whole; an unreadable event without one is set aside.
    assert send(tenant_a, key, cred, json.dumps({"events": [{"event_id": "nul-\u0000-\ud800-id", "nonsense": 1}]}).encode()).status_code == 422
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_event_batches") == 0
    odd = send(tenant_a, key, cred, json.dumps({"events": [{"event_id": "unreadable", "nonsense": 1}]}).encode())
    assert odd.status_code == 201 and odd.json()["quarantined"] == 1
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_events") == 0 and scalar(c, "SELECT count(*) FROM ai_event_batches") == 1
    # A body sent in pieces without a length is cut off at the limit, and a request with a stale time is refused before
    # its body is read at all (the generator is never asked for a second piece).
    limit = tenant_a.client.app.dependency_overrides.get(get_settings, get_settings)().max_request_bytes
    asked = []

    def pieces():
        for i in range(limit // 65_536 + 2):
            asked.append(i)
            yield b"x" * 65_536
    at = now.isoformat()
    h = {"X-ACIP-Tenant": tenant_a.id, "X-ACIP-Credential": cred, "X-ACIP-Sent-At": at, "X-ACIP-Signature": base64.b64encode(b"s" * 64).decode()}
    assert tenant_a.client.post(URL, content=pieces(), headers=h).status_code == 413
    asked.clear()
    stale = {**h, "X-ACIP-Sent-At": (now - timedelta(hours=1)).isoformat()}
    assert tenant_a.client.post(URL, content=pieces(), headers=stale).status_code == 401 and len(asked) <= 1


def test_a_public_key_that_anyone_could_sign_for_is_refused_at_registration(tenant_a):
    """For a point of small order a signature can be made without a private key. The service must not take one as a key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    forged = bytes([1]) + bytes(31) + bytes(32)                # R = the identity point, S = 0: needs no private key
    accepted_a_forgery = 0
    for raw in sorted(machine.SMALL_ORDER_KEYS):
        for variant in (raw, raw[:31] + bytes([raw[31] | 0x80])):  # with either sign bit
            r = tenant_a.post("/machine-credentials", {"name": "weak", "public_key": base64.b64encode(variant).decode()}, role="tenant_admin")
            assert (r.status_code, r.json()["error"]["code"]) == (422, "weak_public_key"), variant.hex()
        # Why: the library itself accepts the forged signature for these, for some message at least.
        try:
            key = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            continue
        for i in range(200):
            try:
                key.verify(forged, b"message %d" % i)
                accepted_a_forgery += 1
                break
            except InvalidSignature:
                pass
    assert accepted_a_forgery >= 4                               # the list is not made of harmless values
    # A real key is never taken for one of them, and the forged signature never verifies for it.
    real = Ed25519PrivateKey.generate()
    assert tenant_a.post("/machine-credentials", {"name": "real", "public_key": public(real)}, role="tenant_admin").status_code == 201
    with pytest.raises(InvalidSignature):
        real.public_key().verify(forged, b"message 0")
    assert tenant_a.get("/machine-credentials").json()["items"][0]["name"] == "real"


@pytest.mark.security
def test_registration_and_revocation_are_an_administrators_and_a_revoked_key_is_refused_and_recorded(tenant_a, tenant_b, monkeypatch):
    key = Ed25519PrivateKey.generate()
    for role in ("viewer", "analyst", "approver", "auditor"):
        assert tenant_a.post("/machine-credentials", {"name": "x", "public_key": public(key)}, role=role).status_code == 403
    assert tenant_a.post("/machine-credentials", {"name": "x", "public_key": "A" * 44}, role="tenant_admin").status_code == 422
    cred = register(tenant_a, key)
    assert tenant_a.post("/machine-credentials", {"name": "again", "public_key": public(key)}, role="tenant_admin").status_code == 409
    # Another tenant neither sees nor can revoke it.
    assert tenant_b.get("/machine-credentials").json()["items"] == []
    assert tenant_b.post(f"/machine-credentials/{cred}/revoke", role="tenant_admin").status_code == 404
    assert tenant_a.post(f"/machine-credentials/{cred}/revoke", role="analyst").status_code == 403
    first = send(tenant_a, key, cred, batch(tenant_a, "pre", 1))
    assert first.status_code == 201
    assert tenant_a.post(f"/machine-credentials/{cred}/revoke", role="tenant_admin").json()["state"] == "revoked"
    assert tenant_a.post(f"/machine-credentials/{cred}/revoke", role="tenant_admin").status_code == 409
    monkeypatch.setattr(machine, "_revoked_noted", {})
    for _ in range(4):                                            # the key keeps being used with the same body
        r = send(tenant_a, key, cred, batch(tenant_a, "post", 1))
        assert r.status_code == 401 and r.json()["error"]["message"] == "A valid batch signature is required."
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_events WHERE event_id LIKE 'post-%'") == 0
        # What arrived before the revocation is kept, and the refused use of the revoked key is on record.
        assert scalar(c, "SELECT count(*) FROM ai_events WHERE event_id LIKE 'pre-%'") == 1
        # ... once, not once per request: a revoked key cannot be used to fill the audit log.
        assert [r["reason"] for r in rows(c, """SELECT reason FROM audit_log WHERE action = 'ai.events.import_signed' AND decision = 'deny'
                                                AND object_id = :c""", c=cred)] == [
            "credential revoked; further uses within 60 minutes are counted, not recorded"]
        # The application role cannot rewrite a credential or a stored batch.
        for sql in ("UPDATE machine_credentials SET public_key = public_key", "UPDATE machine_credentials SET revoked_at = NULL, name = 'y'",
                    "DELETE FROM machine_credentials", "UPDATE ai_event_batches SET accepted = 0", "DELETE FROM ai_event_batches"):
            with pytest.raises(Exception, match="permission denied"), c.begin_nested():
                scalar(c, sql)
