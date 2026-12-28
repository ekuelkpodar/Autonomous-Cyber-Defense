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
    # The agent runtime's role likewise: one permission, held by no person, and neither machine role holds the other's.
    assert [p for p, (_c, roles) in PERMISSIONS.items() if "machine_agent_runtime" in roles] == ["ai.propose_signed"]
    assert PERMISSIONS["ai.propose_signed"][1] == frozenset({"machine_agent_runtime"})
    assert not authorize("tenant_admin", "ai.propose_signed").allow and not authorize("machine_collector", "ai.propose_signed").allow
    assert not authorize("machine_agent_runtime", "ai.events.import_signed").allow and not authorize("machine_agent_runtime", "tenant.read").allow
    assert not authorize("machine_agent_runtime", "ai.propose").allow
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


# ---- agent runtimes: signed decision requests (owner decision of 2026-12-22) ---------------------------------------
DECIDE = "/api/v1/ai/decisions/signed"
AGENT = "dispatch-assistant"


class gateway:
    def __init__(self, tenant, value):
        self.app, self.value = tenant.client.app, value

    def __enter__(self):
        s = get_settings().model_copy(update={"ai_gateway_mode": self.value})
        self.app.dependency_overrides[get_settings] = lambda: s

    def __exit__(self, *a):
        self.app.dependency_overrides.pop(get_settings, None)


def runtime(t, key, agent=AGENT, name="runtime-1 (synthetic)"):
    r = t.post("/machine-credentials", {"name": name, "public_key": public(key), "kind": "agent_runtime", "agent_ref": agent}, role="tenant_admin")
    assert r.status_code == 201, r.text
    return r.json()["id"]


def ask(case: str, request_id: str, **over) -> bytes:
    return json.dumps({**next(b for _, b, _ in demo.proposals() if b["request_id"] == case), "request_id": request_id, **over}).encode()


def decide(t, key, cred, body, *, at=None, version=machine.DECISION_MESSAGE_VERSION, sent_body=None, **over):
    at = at or datetime.now(UTC).isoformat()
    h = {**machine.sign(key, t.id, cred, at, body, version), "Content-Type": "application/json", **over}
    return t.client.post(DECIDE, content=body if sent_body is None else sent_body, headers=h)


@pytest.mark.security
def test_an_agent_runtime_gets_a_decision_for_its_own_agent_from_a_signed_request(tenant_a):
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "LOCAL_ENFORCE")
    key = Ed25519PrivateKey.generate()
    # A runtime credential names an agent in the inventory; a collector names none.
    for bad in ({"kind": "agent_runtime"}, {"kind": "agent_runtime", "agent_ref": "no-such-agent"}, {"kind": "collector", "agent_ref": AGENT}):
        r = tenant_a.post("/machine-credentials", {"name": "x", "public_key": public(key), **bad}, role="tenant_admin")
        assert r.status_code == 422, (bad, r.text)
    cred = runtime(tenant_a, key)
    with gateway(tenant_a, "LOCAL_ENFORCE"):
        body = ask("req-1", "req-signed-1")
        at = datetime.now(UTC).isoformat()
        r = decide(tenant_a, key, cred, body, at=at)
        assert r.status_code == 200, r.text
        out = r.json()
        # The answer is the decision only: no stored facts, no alert, nothing else of the tenant.
        assert set(out) == {*machine.DECISION_ANSWER, "signed", "review"} and "trusted_facts" not in out and "alert_id" not in out
        assert out["outcome"] == "ALLOW" and out["signed"] is True and out["what_happened"] == "allowed locally"
        assert out["external_effect"].startswith("none")
        with tenant_a.conn() as c:
            row = rows(c, "SELECT requested_by, machine_credential_id::text AS m, request_signature_sha256 AS s FROM ai_decisions WHERE id = :i",
                       i=out["decision_id"])[0]
            assert row["requested_by"] is None and row["m"] == cred and len(row["s"]) == 64
            entry = rows(c, "SELECT actor_id::text AS a, reason FROM audit_log WHERE action = 'ai.decision' AND object_id = :i", i=out["decision_id"])[0]
            assert entry["a"] == cred and entry["reason"].endswith("request signed with a registered machine key")
        # The same signed request again is refused; signed again with a new time it is a retry and nothing runs twice.
        again = decide(tenant_a, key, cred, body, at=at)
        assert (again.status_code, again.json()["error"]["code"]) == (409, "request_already_received")
        retry = decide(tenant_a, key, cred, body, at=(datetime.now(UTC) + timedelta(seconds=1)).isoformat())
        assert retry.status_code == 200 and "already_performed" in retry.json()["reason_codes"]
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id = 'req-signed-1'") == 1
        # A deny is a deny, with its reason, and a review can be decided by a person.
        deny = decide(tenant_a, key, cred, ask("req-7", "req-signed-7")).json()
        assert deny["outcome"] == "DENY" and deny["reason_codes"] == ["restricted_data_to_unapproved_destination"] and deny["local_effect"] is None
        held = decide(tenant_a, key, cred, ask("req-3", "req-signed-3")).json()
        assert held["outcome"] == "REQUIRE_REVIEW" and held["review"]["status"] == "pending"
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT requested_by::text FROM ai_reviews WHERE id = :i", i=held["review"]["id"]) == cred
        # Whoever registered the key could have signed the request, so that person is not a second person for it:
        # the administrator who registered it is refused, and another reviewer may decide.
        verdict = {"decision": "approve", "expected_version": 1}
        own = tenant_a.post(f"/ai/reviews/{held['review']['id']}/decision", verdict, role="tenant_admin")
        assert (own.status_code, own.json()["error"]["code"]) == (403, "self_review")
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT status FROM ai_reviews WHERE id = :i", i=held["review"]["id"]) == "pending"
        assert tenant_a.post(f"/ai/reviews/{held['review']['id']}/decision", verdict, role="approver").status_code == 200
        # A person's request is as before and is not marked as signed.
        byhand = tenant_a.post("/ai/decisions", json.loads(ask("req-1", "req-byhand-1")))
        assert byhand.status_code == 200 and "trusted_facts" in byhand.json()
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT machine_credential_id FROM ai_decisions WHERE id = :i", i=byhand.json()["decision_id"]) is None
    listed = {c["id"]: c for c in tenant_a.get("/machine-credentials").json()["items"]}[cred]
    assert (listed["kind"], listed["role"], listed["agent_ref"], listed["decisions"]) == ("agent_runtime", "machine_agent_runtime", AGENT, 4)
    # In OBSERVE nothing is evaluated, for a machine as for a person.
    r = decide(tenant_a, key, cred, ask("req-1", "req-signed-observe"))
    assert (r.status_code, r.json()["error"]["code"]) == (409, "gateway_observe_only")


@pytest.mark.security
def test_a_signed_decision_request_is_refused_for_another_agent_another_kind_of_key_or_a_bad_signature(tenant_a, tenant_b, monkeypatch):
    monkeypatch.setattr(machine, "_revoked_noted", {})
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "LOCAL_ENFORCE")
        other_agent = scalar(c, "SELECT external_id FROM ai_agents WHERE external_id <> :a ORDER BY external_id LIMIT 1", a=AGENT)
    key, stranger, collector_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    cred, collector = runtime(tenant_a, key), register(tenant_a, collector_key, "collector-2 (synthetic)")
    body = ask("req-1", "req-refused-1")
    now = datetime.now(UTC)
    with gateway(tenant_a, "LOCAL_ENFORCE"):
        with tenant_a.conn() as c:
            before = (scalar(c, "SELECT count(*) FROM audit_log"), scalar(c, "SELECT count(*) FROM ai_decisions"))
        unsigned = [
            decide(tenant_a, stranger, cred, body),                                                    # another key
            decide(tenant_a, key, cred, body, sent_body=body.replace(b"req-refused-1", b"req-refused-2")),  # body changed after signing
            decide(tenant_a, key, cred, body, version=machine.MESSAGE_VERSION),                        # signed as a batch, sent as a decision request
            decide(tenant_a, key, cred, body, at=(now - timedelta(minutes=6)).isoformat()),            # too old
            decide(tenant_a, key, cred, body, **{"X-ACIP-Tenant": tenant_b.id}),                       # sent to another tenant
            tenant_a.client.post(DECIDE, content=body, headers={**tenant_a.h("tenant_admin"), "Content-Type": "application/json"}),  # a person's token
        ]
        for r in unsigned:
            assert (r.status_code, r.json()["error"]["code"]) == (401, "unauthenticated"), r.text
        assert len({r.json()["error"]["message"] for r in unsigned}) == 1
        # A decision signature is not a batch signature either.
        h = {**machine.sign(key, tenant_a.id, cred, now.isoformat(), body, machine.DECISION_MESSAGE_VERSION), "Content-Type": "application/json"}
        assert tenant_a.client.post(URL, content=body, headers=h).status_code == 401
        with tenant_a.conn() as c:
            assert before == (scalar(c, "SELECT count(*) FROM audit_log"), scalar(c, "SELECT count(*) FROM ai_decisions"))

        # A valid key used for an agent it is not registered for: refused, recorded once, nothing decided.
        for i in range(3):
            r = decide(tenant_a, key, cred, ask("req-1", f"req-other-{i}", agent_ref=other_agent or "someone-else"))
            assert (r.status_code, r.json()["error"]["code"]) == (403, "agent_not_bound")
        # A collector's key holds no permission to ask for a decision: one answer, recorded once.
        for _ in range(2):
            r = decide(tenant_a, collector_key, collector, body)
            assert (r.status_code, r.json()["error"]["code"]) == (401, "unauthenticated")
        # And a runtime's key cannot send events.
        events = batch(tenant_a, "from-runtime", 1)
        h = {**machine.sign(key, tenant_a.id, cred, datetime.now(UTC).isoformat(), events), "Content-Type": "application/json"}
        assert tenant_a.client.post(URL, content=events, headers=h).status_code == 401
        # A body that is not a decision request.
        r = decide(tenant_a, key, cred, b'{"events": []}')
        assert (r.status_code, r.json()["error"]["code"]) == (422, "invalid_request")
        # Revoked: one answer, recorded once however often it is tried.
        assert tenant_a.post(f"/machine-credentials/{cred}/revoke", {}, role="tenant_admin").status_code == 200
        for i in range(3):
            assert decide(tenant_a, key, cred, ask("req-1", f"req-revoked-{i}")).status_code == 401
        with tenant_a.conn() as c:
            denies = rows(c, "SELECT actor_id::text AS a, reason FROM audit_log WHERE action = 'ai.propose_signed' AND decision = 'deny' ORDER BY seq")
            assert [(d["a"], d["reason"].split(";")[0]) for d in denies] == [
                (cred, "request names an agent this credential is not registered for"),
                (collector, denies[1]["reason"].split(";")[0]), (cred, "credential revoked")]
            assert scalar(c, "SELECT count(*) FROM ai_decisions") == before[1]
            assert scalar(c, "SELECT count(*) FROM ai_events WHERE event_id LIKE 'from-runtime%'") == 0
        # The collector's key was refused above for its kind. Revoked within the same hour, its next use is recorded
        # as revoked all the same: the two refusals are throttled apart.
        assert tenant_a.post(f"/machine-credentials/{collector}/revoke", {}, role="tenant_admin").status_code == 200
        assert decide(tenant_a, collector_key, collector, body).status_code == 401
        with tenant_a.conn() as c:
            assert scalar(c, """SELECT count(*) FROM audit_log WHERE action = 'ai.propose_signed' AND actor_id = CAST(:c AS uuid)
                                AND reason LIKE 'credential revoked%'""", c=collector) == 1


@pytest.mark.security
def test_a_signed_request_in_shadow_runs_nothing_and_a_request_without_its_headers_gets_the_one_answer(tenant_a):
    with tenant_a.conn() as c:
        demo.seed_freight(c, tenant_a.id, tenant_a.users["analyst"], "SHADOW")
    key = Ed25519PrivateKey.generate()
    cred = runtime(tenant_a, key)
    with gateway(tenant_a, "SHADOW"):
        out = decide(tenant_a, key, cred, ask("req-1", "req-shadow-1")).json()
        # SHADOW says what would happen and runs nothing, for a machine as for a person.
        assert (out["outcome"], out["what_happened"], out["local_effect"], out["mode"]) == ("ALLOW", "would allow", None, "SHADOW")
        held = decide(tenant_a, key, cred, ask("req-3", "req-shadow-3")).json()
        # A machine is told that a review exists and until when, and nothing else about it: not who asked or decides.
        assert held["outcome"] == "REQUIRE_REVIEW" and set(held["review"]) == {"id", "status", "expires_at"}
        with tenant_a.conn() as c:
            assert scalar(c, "SELECT count(*) FROM ai_fixture_effects WHERE request_id LIKE 'req-shadow-%'") == 0
            counted = (scalar(c, "SELECT count(*) FROM ai_decisions"), scalar(c, "SELECT count(*) FROM audit_log"))
        # Each header missing in turn, and none at all: one answer, nothing decided, nothing recorded.
        body = ask("req-1", "req-shadow-headers")
        full = {**machine.sign(key, tenant_a.id, cred, datetime.now(UTC).isoformat(), body, machine.DECISION_MESSAGE_VERSION),
                "Content-Type": "application/json"}
        answers = [tenant_a.client.post(DECIDE, content=body, headers={k: v for k, v in full.items() if k != gone})
                   for gone in ("X-ACIP-Tenant", "X-ACIP-Credential", "X-ACIP-Sent-At", "X-ACIP-Signature")]
        answers.append(tenant_a.client.post(DECIDE, content=body, headers={"Content-Type": "application/json"}))
        assert {(r.status_code, r.json()["error"]["code"], r.json()["error"]["message"]) for r in answers} == \
            {(401, "unauthenticated", "A valid request signature is required.")}
        with tenant_a.conn() as c:
            assert counted == (scalar(c, "SELECT count(*) FROM ai_decisions"), scalar(c, "SELECT count(*) FROM audit_log"))


@pytest.mark.security
def test_a_tenant_can_refuse_unsigned_batches_and_signed_ones_still_enter(tenant_a, tenant_b):
    SET = "/ai/events/intake-settings"
    unsigned = lambda t, prefix: t.post("/ai/events/batches", json.loads(batch(t, prefix, 1)))  # noqa: E731
    first = tenant_a.get(SET, role="viewer").json()
    assert first["require_signed_batches"] is False and first["version"] == 0 and first["active_collector_keys"] == 0
    assert unsigned(tenant_a, "u0").status_code == 201                                    # off by default: as before
    # Only the role that manages machine credentials may change it, and only against the version it read.
    assert tenant_a.put(SET, {"require_signed_batches": True, "expected_version": 0}, role="analyst").status_code == 403
    assert tenant_a.put(SET, {"require_signed_batches": "yes", "expected_version": 0}, role="tenant_admin").status_code == 422
    on = tenant_a.put(SET, {"require_signed_batches": True, "expected_version": 0}, role="tenant_admin")
    assert on.status_code == 200 and on.json()["require_signed_batches"] is True and on.json()["version"] == 1
    assert "No collector key is active" in on.json()["warning"]                           # said, not prevented
    assert tenant_a.put(SET, {"require_signed_batches": False, "expected_version": 0}, role="tenant_admin").status_code == 409
    with tenant_a.conn() as c:
        events = scalar(c, "SELECT count(*) FROM ai_events")
    refused = unsigned(tenant_a, "u1")
    assert (refused.status_code, refused.json()["error"]["code"]) == (403, "unsigned_batches_refused")
    with tenant_a.conn() as c:
        assert scalar(c, "SELECT count(*) FROM ai_events") == events                      # nothing of the batch was stored
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.events.unsigned_refused' AND decision = 'deny'") == 1
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.intake_settings'") == 1
    # A signed batch enters as before, and the warning goes once a key is active.
    key = Ed25519PrivateKey.generate()
    cred = register(tenant_a, key)
    assert send(tenant_a, key, cred, batch(tenant_a, "s1", 1)).status_code == 201
    assert tenant_a.get(SET).json()["warning"] is None and tenant_a.get(SET).json()["active_collector_keys"] == 1
    # Another tenant is not affected and cannot see the setting.
    assert tenant_b.get(SET).json()["require_signed_batches"] is False and unsigned(tenant_b, "b0").status_code == 201
    # Off again: unsigned batches are accepted from then on.
    off = tenant_a.put(SET, {"require_signed_batches": False, "expected_version": 1}, role="tenant_admin")
    assert off.status_code == 200 and off.json()["version"] == 2 and unsigned(tenant_a, "u2").status_code == 201
