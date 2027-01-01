"""Access review over the identity inventory (041) and dependency inventory with signed-provenance checks (066)."""
import base64
import datetime as dt
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.core.db import rows
from packages.risk import access_review, provenance
from tests.test_exposure import _audit_entries

NOW = dt.datetime.now(dt.UTC)


def _pairs(t, **params):
    return {(i["identity"]["external_id"], i["asset"]["external_id"]): i for i in t.get("/access-review", params=params).json()["items"]}


def test_every_stated_authorization_is_listed_with_its_newest_review_decision(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_a.post("/imports/assets", {"identities": [{"external_id": "id-left", "principal_type": "human", "status": "disabled",
                                                       "authorized_assets": ["demo-idp-01"]}]})
    before = _audit_entries(tenant_a)
    doc = tenant_a.get("/access-review", role="viewer").json()
    assert doc["complete"] is True and doc["totals"]["authorizations"] == 5 and doc["totals"]["never_reviewed"] == 5 and doc["totals"]["identity_not_active"] == 1
    assert _audit_entries(tenant_a) == before and "removes nothing" in doc["caution"]
    got = _pairs(tenant_a)
    pair = got[("id-svc-portal", "demo-web-01")]
    assert pair["state"] == "never_reviewed" and pair["last_decision"] is None and got[("id-left", "demo-idp-01")]["identity_not_active"] is True
    body = {"identity_id": pair["identity"]["id"], "asset_id": pair["asset"]["id"], "decision": "keep", "note": "synthetic review"}
    assert tenant_a.post("/access-review/decisions", body, role="analyst").status_code == 403
    made = tenant_a.post("/access-review/decisions", body, role="approver")
    assert made.status_code == 201 and made.json()["effect"].startswith("recorded only"), made.text
    assert _pairs(tenant_a)[("id-svc-portal", "demo-web-01")]["state"] == "kept_within_period"
    # A later flag is the newest decision. The authorization itself is untouched: it is the inventory's.
    left = got[("id-left", "demo-idp-01")]
    flag = {"identity_id": left["identity"]["id"], "asset_id": left["asset"]["id"], "decision": "flag_for_removal"}
    assert tenant_a.post("/access-review/decisions", flag, role="approver").status_code == 201
    assert tenant_a.post("/access-review/decisions", {**body, "decision": "flag_for_removal"}, role="approver").status_code == 201
    now = tenant_a.get("/access-review").json()
    assert now["totals"] == {"authorizations": 5, "identities": 4, "identity_not_active": 1, "never_reviewed": 3, "kept_within_period": 0,
                             "kept_longer_ago": 0, "flagged_for_removal_and_still_stated": 2}
    with tenant_a.conn() as c:
        assert len(rows(c, "SELECT 1 FROM identity_assets")) == 5
        aged = access_review.review(c, within_days=90, now=NOW + dt.timedelta(days=200))
    assert aged["totals"]["flagged_for_removal_and_still_stated"] == 2
    # A pair the inventory does not state, or another tenant's, is not found; nothing of this tenant shows elsewhere.
    assert tenant_a.post("/access-review/decisions", {**body, "asset_id": left["asset"]["id"], "identity_id": got[("id-alex-analyst", "demo-workstation-01")]["identity"]["id"]},
                         role="approver").status_code == 404
    assert tenant_b.post("/access-review/decisions", body, role="approver").status_code == 404
    assert tenant_b.get("/access-review").json()["items"] == []
    for statement in ("UPDATE access_review_decisions SET decision = 'keep'", "DELETE FROM access_review_decisions"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_kept_decision_ages_and_a_capped_read_judges_nothing(tenant_a, monkeypatch):
    tenant_a.seed()
    pair = _pairs(tenant_a)[("id-pat-admin", "demo-idp-01")]
    tenant_a.post("/access-review/decisions", {"identity_id": pair["identity"]["id"], "asset_id": pair["asset"]["id"], "decision": "keep"}, role="approver")
    with tenant_a.conn() as c:
        later = access_review.review(c, within_days=90, now=NOW + dt.timedelta(days=120))
    assert later["totals"]["kept_longer_ago"] == 1 and later["totals"]["kept_within_period"] == 0
    assert tenant_a.get("/access-review", params={"within_days": 0}).status_code == 422
    monkeypatch.setattr(access_review, "PAIR_CAP", 1)
    capped = tenant_a.get("/access-review").json()
    assert capped["complete"] is None and capped["items"] == []


# ---- provenance -----------------------------------------------------------------------------
def _key():
    k = Ed25519PrivateKey.generate()
    return k, base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def _envelope(key, subjects, predicate=None, ptype="https://slsa.dev/provenance/v1", statement_type="https://in-toto.io/Statement/v1"):
    statement = {"_type": statement_type, "subject": [{"name": n, "digest": {"sha256": d}} for n, d in subjects], "predicateType": ptype,
                 "predicate": predicate if predicate is not None else {"runDetails": {"builder": {"id": "https://example.invalid/synthetic-builder"}},
                                                                       "buildDefinition": {"internalParameters": {"token": "MUST-NOT-BE-STORED"}}}}
    payload = json.dumps(statement).encode()
    sig = key.sign(provenance.pae(provenance.PAYLOAD_TYPE, payload))
    return json.dumps({"payloadType": provenance.PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
                       "signatures": [{"keyid": "synthetic", "sig": base64.b64encode(sig).decode()}]})


def _sbom(t, asset, components):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"type": "library", "name": n, "version": v, "purl": f"pkg:generic/synthetic/{n}@{v}", **({"hashes": [{"alg": "SHA-256", "content": h}]} if h else {})}
        for n, v, h in components]}
    r = t.client.post(f"/api/v1/imports/sbom?asset={asset}", headers=t.h("analyst"), content=json.dumps(doc))
    assert r.status_code == 201, r.text


def _groups(t):
    return {g["package"].rsplit("/", 1)[-1]: g for g in t.get("/supply-chain/components").json()["groups"]}


H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64


def test_a_component_is_attested_only_by_a_statement_signed_with_a_registered_key(tenant_a, tenant_b):
    tenant_a.seed()
    _sbom(tenant_a, "demo-web-01", [("alpha", "1.0", H1), ("beta", "1.0", H2), ("gamma", "1.0", None), ("delta", "1.0", H3)])
    _sbom(tenant_a, "demo-idp-01", [("alpha", "1.0", H1), ("delta", "1.0", H1)])
    got = _groups(tenant_a)
    assert got["alpha@1.0"]["provenance"] == "no_statement_for_this_hash" and got["alpha@1.0"]["assets"] == 2
    assert got["gamma@1.0"]["provenance"] == "no_hash_stated" and got["delta@1.0"]["provenance"] == "hashes_differ_between_assets"
    key, public = _key()
    other_key, _ = _key()
    good = _envelope(key, [("alpha.tar", H1)])
    send = lambda env, t=tenant_a, role="analyst": t.post("/supply-chain/attestations", {"envelope": env}, role=role)  # noqa: E731
    # No key is registered yet: the statement is refused, nothing is stored, and the refusal is in the audit log.
    before = _audit_entries(tenant_a)
    refused = send(good)
    assert refused.status_code == 422 and refused.json()["error"]["code"] == "signature_not_verified"
    assert _audit_entries(tenant_a) == before + 1
    assert tenant_a.post("/supply-chain/signers", {"name": "ci", "public_key": public}, role="analyst").status_code == 403
    signer = tenant_a.post("/supply-chain/signers", {"name": "synthetic build system", "public_key": public}, role="tenant_admin")
    assert signer.status_code == 201 and "public_key" not in signer.json(), signer.text
    assert tenant_a.post("/supply-chain/signers", {"name": "again", "public_key": public}, role="tenant_admin").status_code == 409
    assert tenant_a.post("/supply-chain/signers", {"name": "zero", "public_key": base64.b64encode(bytes(32)).decode()}, role="tenant_admin").status_code == 422
    assert tenant_a.post("/supply-chain/signers", {"name": "short", "public_key": "AAAA"}, role="tenant_admin").status_code == 422
    # Signed with another key, or changed after signing: refused.
    assert send(_envelope(other_key, [("alpha.tar", H1)])).status_code == 422
    tampered = json.loads(good)
    tampered["payload"] = base64.b64encode(base64.b64decode(tampered["payload"]).replace(H1.encode(), H2.encode())).decode()
    assert send(json.dumps(tampered)).status_code == 422
    assert send(good, role="viewer").status_code == 403
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM provenance_attestations") == []
    ok = send(good)
    assert ok.status_code == 201, ok.text
    assert ok.json()["signed_with"] == "synthetic build system" and ok.json()["subjects"] == 1
    assert ok.json()["builder_id"] == "https://example.invalid/synthetic-builder" and "not proof" in ok.json()["wording"]
    assert send(good).status_code == 200                                     # the same envelope is the same record
    with tenant_a.conn() as c:
        kept = json.dumps([dict(r) for r in rows(c, "SELECT * FROM provenance_attestations")] + [dict(r) for r in rows(c, "SELECT * FROM provenance_subjects")],
                          default=str)
    assert "MUST-NOT-BE-STORED" not in kept and "internalParameters" not in kept
    got = _groups(tenant_a)
    assert got["alpha@1.0"]["provenance"] == "attested" and got["alpha@1.0"]["statement"]["signer"] == "synthetic build system"
    # Delta states two hashes, one of which is attested: the difference is what is shown, not the attestation.
    assert got["delta@1.0"]["provenance"] == "hashes_differ_between_assets" and got["beta@1.0"]["provenance"] == "no_statement_for_this_hash"
    doc = tenant_a.get("/supply-chain/components", role="viewer").json()
    assert doc["totals"]["attested"] == 1 and doc["totals"]["hashes_differ_between_assets"] == 1 and "does not show the build was sound" in doc["caution"]
    assert doc["groups"][0]["provenance"] == "hashes_differ_between_assets"
    # The other tenant has neither the key nor the statement, and cannot use this tenant's.
    assert send(good, t=tenant_b).status_code == 422
    assert tenant_b.get("/supply-chain/signers").json()["items"] == []
    assert tenant_b.post(f"/supply-chain/signers/{signer.json()['id']}/revoke", {}, role="tenant_admin").status_code == 404
    # Once the key is revoked, what it signed is no longer a pass, and it accepts nothing new.
    assert tenant_a.post(f"/supply-chain/signers/{signer.json()['id']}/revoke", {}, role="tenant_admin").status_code == 200
    assert tenant_a.post(f"/supply-chain/signers/{signer.json()['id']}/revoke", {}, role="tenant_admin").status_code == 409
    assert _groups(tenant_a)["alpha@1.0"]["provenance"] == "signer_revoked"
    assert send(_envelope(key, [("beta.tar", H2)])).status_code == 422
    for statement in ("UPDATE provenance_subjects SET sha256 = sha256", "DELETE FROM provenance_attestations", "UPDATE provenance_signers SET public_key = 'x'",
                      "DELETE FROM provenance_signers"):
        with pytest.raises(DBAPIError), tenant_a.conn() as c:
            c.execute(text(statement))


def test_a_signed_envelope_that_is_not_a_usable_statement_is_refused(tenant_a, monkeypatch):
    key, public = _key()
    assert tenant_a.post("/supply-chain/signers", {"name": "synthetic", "public_key": public}, role="tenant_admin").status_code == 201
    send = lambda env: tenant_a.post("/supply-chain/attestations", {"envelope": env})  # noqa: E731
    sign = lambda payload: json.dumps({"payloadType": provenance.PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(), "signatures": [  # noqa: E731
        {"sig": base64.b64encode(key.sign(provenance.pae(provenance.PAYLOAD_TYPE, payload))).decode()}]})
    for env, code in [("not json", "invalid_envelope"), ("[]", "invalid_envelope"),
                      (json.dumps({"payloadType": "text/plain", "payload": "", "signatures": [{"sig": ""}]}), "invalid_envelope"),
                      (json.dumps({"payloadType": provenance.PAYLOAD_TYPE, "payload": "!!", "signatures": [{"sig": "AA=="}]}), "invalid_envelope"),
                      (json.dumps({"payloadType": provenance.PAYLOAD_TYPE, "payload": "AA==", "signatures": []}), "invalid_envelope"),
                      (json.dumps({"payloadType": provenance.PAYLOAD_TYPE, "payload": "AA==", "signatures": [{"sig": 5}]}), "invalid_envelope"),
                      (sign(b"not json"), "invalid_statement"), (sign(b"{}"), "invalid_statement"),
                      (_envelope(key, []), "invalid_statement"), (_envelope(key, [("a", "ABC")]), "invalid_statement"),
                      (_envelope(key, [("a", H1.upper().replace("1", "A"))]), "invalid_statement"), (_envelope(key, [("", H1)]), "invalid_statement"),
                      (_envelope(key, [("a", H1)], ptype=""), "invalid_statement"),
                      (_envelope(key, [("a", H1)], statement_type="https://example.invalid/other"), "invalid_statement")]:
        r = send(env)
        assert r.status_code == 422 and r.json()["error"]["code"] == code, (env[:80], r.text)
    with tenant_a.conn() as c:
        assert rows(c, "SELECT 1 FROM provenance_attestations") == []
    # An older statement type and a predicate without a builder are read; the builder is then not stated.
    old = send(_envelope(key, [("a", H1), ("a", H1), ("b", H2)], predicate={}, statement_type="https://in-toto.io/Statement/v0.1"))
    assert old.status_code == 201 and old.json()["builder_id"] is None and old.json()["subjects"] == 2
    monkeypatch.setattr(provenance, "COMPONENT_CAP", 0)
    tenant_a.seed()
    assert tenant_a.get("/supply-chain/components").json()["complete"] is None
